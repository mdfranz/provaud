# provaud architecture

provaud is a read-only CLI for inventorying and auditing API keys and related account data from OpenRouter, Anthropic, and OpenAI. This document describes the implementation. See [README.md](README.md) for usage and [PLAN.md](PLAN.md) for the design and provider API research.

```mermaid
flowchart TD
    Entry["Command entry point"] --> CLI["CLI and target selection"]
    Entry --> TUI["Terminal viewer (provaud tui)"]
    TUI --> Config
    TUI --> App
    CLI --> Config["Config and secret references"]
    CLI --> App["Per-target collection and checks"]
    App --> Clients["Provider clients and GET-only HTTP"]
    Clients --> API["Provider APIs"]
    App --> Report["Normalized report"]
    Report --> Output["Audit report or inventory output"]
    App --> Snapshots["Snapshot and diff with audit --state"]
    Clients --> Logs["Request log"]
    Clients --> Records["SQLite request metadata with --state"]
```

## Package map

See the [command tree guide](cmd/IMPL.md) and [internal package guide](internal/IMPL.md) for directory-level entry points.

| Package | Responsibility |
| --- | --- |
| [cmd/provaud](cmd/provaud/IMPL.md) | Process entry point, interrupt cancellation, and dispatch of `tui` |
| [internal/cli](internal/cli/IMPL.md) | Argument parsing, run lifecycle, and text and JSON output |
| [internal/tui](internal/tui/IMPL.md) | `provaud tui`: the read-only terminal viewer (Bubble Tea) |
| [internal/config](internal/config/IMPL.md) | Target loading and selection, credential references, and default paths |
| [internal/secrets](internal/secrets/IMPL.md) | Resolve environment references and redact credential formatting |
| [internal/app](internal/app/IMPL.md) | Collect, normalize, check, and compare snapshots; open the run session (log, run ID) |
| [internal/model](internal/model/IMPL.md) | Shared inventory, reports, findings, and snapshot shapes |
| [internal/provider](internal/provider/IMPL.md) | Shared HTTP policy and optional listing interfaces |
| [internal/provider/openrouter](internal/provider/openrouter/IMPL.md) | OpenRouter endpoints and offset pagination |
| [internal/provider/anthropic](internal/provider/anthropic/IMPL.md) | Anthropic endpoints, normalization helpers, and analytics paging |
| [internal/provider/openai](internal/provider/openai/IMPL.md) | OpenAI endpoints, cursor pagination, and project conversion |
| [internal/sanitize](internal/sanitize/IMPL.md) | Clean provider text |
| [internal/logging](internal/logging/IMPL.md) | Local JSON logs and per-attempt HTTP log records |
| [internal/store](internal/store/IMPL.md) | SQLite run and request metadata, plus JSON snapshot history |
| [internal/testrouter](internal/testrouter/IMPL.md) | OpenRouter test server |
| [internal/testanthropic](internal/testanthropic/IMPL.md) | Anthropic test server |
| [internal/testopenai](internal/testopenai/IMPL.md) | OpenAI test server |

## Command flow

1. The CLI parses the command and selects targets from the config or built-in provider defaults. It opens the run log and opens the request database when state collection is enabled.
2. The app handles each target independently and in order. It resolves the target's credential and, for providers with an organization identity, checks any configured expected organization before collecting inventory.
3. Each collector makes provider-specific reads, normalizes the results into a report, adds coverage gaps, and runs its checks. On an audit with `--state` it also compares the normalized key configuration with that target's latest snapshot and saves the current one.
4. The CLI renders the result. A multi-target run still prints successful target results when another target fails, and exits unsuccessfully in that case.

`provaud tui` is a sibling front end: `cmd/provaud` calls `tui.Main`, which selects targets the same way and opens the same `app.Session` (request log and run ID), then runs `app.AuditTarget` per target from Bubble Tea commands and supports per-tab search, status/findings filtering, and stable sorting. It never imports `cli`, keeps no snapshots or request database, and writes nothing to the terminal outside the UI.

`list` and `get` reuse the same live collection path. They project the report onto keys, containers, or principals and omit audit findings from the output. `get` matches an exact ID first, then an exact name (or email for principals). Both record request metadata when `--state` is set and leave the audit snapshot baseline alone.

## Provider differences

| Provider | What the collector reads | Coverage limits |
| --- | --- | --- |
| OpenRouter | Visible workspaces and inference keys, workspace settings, memberships and budget presence | A first-page workspace refusal can limit collection to the credential's workspace. Management keys and an audit trail are unavailable. |
| Anthropic | Organization keys, workspaces, members, invites, rate limits, Compliance API settings, and analytics | Last use is inferred from usage buckets when attributed to keys. Stale findings require enough complete history. Compliance settings describe posture and the collector does not read compliance activity. |
| OpenAI | Organization, active and archived projects, keys in active projects, the Admin key listing, organization users, and project service accounts | Archived project keys cannot be listed. Some Admin listing entries lack a confirmed project. Default project and Admin key permissions are unverified. The collector does not fetch usage, cost, invites, project rate limits, or audit events. |

## Boundaries and local state

- **Read-only API access.** The shared HTTP transport accepts only GET and disables redirects. Each collector reports known gaps explicitly. A malformed or interrupted inventory can fail its target rather than look like an empty account.
- **Target isolation.** A target owns its credential, organization check, coverage, and snapshot namespace. Targets in one run share a run ID for log and request correlation.
- **Untrusted text.** Provider clients clean display fields and structured API error messages, and terminal formatters sanitize cells. The shared HTTP client redacts the audit credential from structured API error messages. Credential wrappers redact themselves when formatted, logged or encoded.
- **Local writes.** The JSON log captures run and request metadata. SQLite recording is opt-in with `--state` for all three commands. The log transport and recorder capture no request headers or request or response bodies. Audit snapshots keep each key's normalized record (including redacted hints, dates, last use, and findings), the run's principals, and coverage, omitting per-key usage totals, raw bodies, headers, and credentials; forgotten `last_used_at` values are carried forward only within the same organization and complete coverage. Normal report output can contain names, IDs, masked hints, and emails. Treat it and local state as private.

## Testing

Provider and CLI tests use `httptest` servers with placeholder fixtures. The fake servers capture requests so tests can assert methods, paths, filters, and pagination. The shared HTTP tests cover request safety and retry behavior. The CLI tests exercise command parsing, mixed target outcomes, output, and state. App, config, secrets, sanitize, and store tests cover their logic independently. See the package guides for test locations.
