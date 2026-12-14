# provaud

A read-only audit of LLM provider API keys. It flags risky keys and reports what changed since the last run. OpenRouter, Anthropic and OpenAI are supported.

## Quick start

Needs Go 1.26.12 or later (older versions download it automatically), a C compiler (the SQLite driver uses cgo, so `CGO_ENABLED=0` builds cannot run an audit) and a management or admin key for each provider you audit.

### OpenRouter

Create a [management key](https://openrouter.ai/settings/management-keys) with **Read Only** access to API keys and Workspaces.

<img src="docs/images/openrouter-management-keys.png" alt="OpenRouter Keys page, Management keys tab, with the New management key button" width="800">

```bash
export OPENROUTER_MANAGEMENT_KEY=...
go run ./cmd/provaud audit openrouter
```

### Anthropic

Set a Console [Admin API key](https://platform.claude.com/docs/en/manage-claude/admin-api-keys) (`sk-ant-admin01-...`). `provaud` only sends `GET` requests, but the key itself is **not read-only**, so give it a short expiry.

<img src="docs/images/anthropic-keys.png" alt="Claude Console Keys menu, with Admin keys below API keys" width="800">

```bash
export ANTHROPIC_ADMIN_KEY=...
go run ./cmd/provaud audit anthropic
```

### OpenAI

Set an [Admin API key](https://platform.openai.com/settings/organization/admin-keys) (`sk-admin-...`). Only organization owners can create one. Give it read-only permissions and a short expiry; `provaud` only sends `GET` requests but cannot check what the key may do.

<img src="docs/images/openai-admin-keys.png" alt="OpenAI organization settings menu, with Admin keys" width="240">

```bash
export OPENAI_ADMIN_KEY=...
go run ./cmd/provaud audit openai
```

### All providers

Run `provaud audit` without a provider name to audit all configured targets (or all providers whose default environment variables are set when no config file is present).

## List and get

`list` shows every object of one kind and `get` shows all fields of one:

```bash
provaud list <target|provider> <object>
provaud get <target|provider> <object> <id|name>
```

| Object | Also accepted | OpenRouter | Anthropic | OpenAI |
| :--- | :--- | :--- | :--- | :--- |
| `keys` | `key` | keys | keys | project and Admin keys |
| `workspaces` | `projects`, `containers` | workspaces | workspaces | projects |
| `users` | `principals` | workspace members | organization users | users and key owners |

Singular and plural names work. `get` matches an ID first, then a name (or a user's email); a name shared by several IDs is an error that lists them. Both take `--config`, `--state-dir`, `--usage-lookback-days` and `--json`, make the same requests as `audit`, and never save or compare snapshots.

## Flags

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--config FILE` | `$XDG_CONFIG_HOME/provaud/config.json` (if present) | JSON config file defining targets (`env://` secret references only) |
| `--stale-days N` | 30 | Flag keys idle for more than N days |
| `--max-age-days N` | 90 | Flag keys created more than N days ago |
| `--expiry-days N` | 14 | Flag keys expiring within N days |
| `--usage-lookback-days N\|max` | `max(90, stale-days + 3)` | Days of Anthropic usage history to read, or `max` (up to 364 days, from 2026-01-01), without changing `--stale-days`. Must be at least `stale-days + 3` or `max`. Each extra 31 days adds requests to both `/analytics/usage` and `/analytics/cost`. |
| `--state-dir DIR` | `$XDG_STATE_HOME/provaud`, else `~/.local/state/provaud` | Where snapshots and the request database are saved |
| `--json` | off | Print the full report as JSON |

The three threshold flags apply to `audit` only.

Exit codes: `0` the command ran (with or without findings), `1` it failed or `get` found nothing, `2` bad usage.

`PROVAUD_LOG_PATH` and `PROVAUD_LOG_LEVEL` (`debug`, `info`, `warn`, `error`) control the local log, which defaults to `provaud.log` in the default state directory.

Every run and provider request is recorded in `provaud.db` in the state directory, without headers, credentials or response bodies. `--state-dir` sets its location; without the flag, `PROVAUD_DB` can name another file.

## Findings

| Provider | Key findings |
| :--- | :--- |
| OpenRouter | `stale`, `no-expiry`, `expiring`, `no-limit`, `old`, `byok-uncapped`, `duplicate-name`, `disabled`, `expired` |
| Anthropic | `stale`, `no-expiry`, `expiring`, `old`, `duplicate-name`, `inactive`, `expired` |
| OpenAI | `stale`, `no-expiry`, `expiring`, `old`, `duplicate-name`, `inactive`, `expired`, `excess-admin` (more than two active Admin keys) |

The Anthropic and OpenAI reports also have posture findings about the audit key, and Anthropic's about the account.

## What it cannot see

- Anthropic does not report when a key was last used. `provaud` infers it from daily usage analytics (`max(90, stale-days + 3)` days of history by default, extendable up to 364 days back to 2026-01-01 with `--usage-lookback-days N` or `--usage-lookback-days max`; each extra 31 days adds requests to both `/analytics/usage` and `/analytics/cost`), which lag 4 to 24 hours. A key is called stale only when that data covers the whole idle period, judged as of the time the data reaches (`covered_through`). Cost per key is omitted when the cost data is incomplete.
- Anthropic Admin API keys are not listed, and there are no per-key spend limits.
- A workspace-scoped OpenRouter key covers only its own workspace; the report says `PARTIAL COVERAGE`. Use an organization-scoped key to cover every workspace.
- Personal and organization accounts need separate runs. Give each its own `--state-dir`.
- OpenRouter does not list management keys and has no audit log.
- OpenAI audit logs and spend limits are not read yet. Members and service accounts are read only to name key owners (the `principals` list in `--json`), not checked. Keys whose owner or redacted value OpenAI no longer retains are not listed.
- Keys created and deleted between two runs are missed.

Reports contain key names, IDs, masked hints, and the names and emails of people. Do not paste them into issues or pull requests.

## Development

```bash
make          # list targets
make check    # gofmt, go vet, go test
make install  # to ~/.local/bin
```

CI also runs the race detector, a linter and a vulnerability scan. See [PLAN.md](PLAN.md) for the design and [CLAUDE.md](CLAUDE.md) for the working rules.
