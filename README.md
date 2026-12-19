# provaud

A read-only audit of LLM provider API keys. It flags risky keys and, with `--state`, reports what changed since the last run. OpenRouter, Anthropic and OpenAI are supported.

## Read-only, and every request is logged

**`provaud` only reads.** The HTTP client shared by all providers refuses every method but `GET` before it reaches the network, and does not follow redirects. This limits what `provaud` does, not what your key can do: an Anthropic Admin key can write, so keep audit keys short-lived.

**Every provider API request is logged**, one line per attempt, retries and failures included, so you can check what was called. The log is written on every run, with or without `--state`, to `~/.local/state/provaud/provaud.log` (or under `$XDG_STATE_HOME`; `PROVAUD_LOG_PATH` overrides it):

```json
{"time":"2026-01-01T12:00:00Z","level":"INFO","msg":"provider request","run_id":"0000000000000000","target":"anthropic","provider":"anthropic","method":"GET","host":"api.anthropic.com","path":"/v1/organizations/api_keys","params":"limit=1000","duration_ms":100,"status_code":200}
```

A line has the method, host, path, query string, duration and status or error, never headers, credentials or bodies. Query strings can contain account identifiers, so do not share the log as is. Successful requests are logged at `info`, the default: setting `PROVAUD_LOG_LEVEL` to `warn` or `error` hides them.

```bash
jq -r 'select(.method) | [.time, .method, .host, .path, .status_code] | @tsv' ~/.local/state/provaud/provaud.log
```

With `--state`, requests are also recorded in `provaud.db`.

## Quick start

Needs Go 1.26.12 or later (older versions download it automatically), a C compiler (the SQLite driver uses cgo, so `CGO_ENABLED=0` builds cannot run an audit) and a management or admin key for each provider you audit.

### OpenRouter

Create a [management key](https://openrouter.ai/docs/guides/overview/auth/management-api-keys). Where you create it sets its scope, so for every workspace use the [organization's Management keys page](https://openrouter.ai/settings/management-keys). A key made on a workspace's **Keys** → **Management keys** tab covers only that workspace. The organization page lists both, with a **Scope** column.

<img src="docs/images/openrouter-management-keys.png" alt="OpenRouter Organization management keys page, showing Organization and Workspace scopes" width="600">

| Option | Choices |
| :--- | :--- |
| Name | Free text |
| Expiration | Chosen at creation; set one |
| Access level | **Read/write**, **Read only** (all reads the scope allows) or **Custom** (per resource: **Read Only**, **Read & Write** where offered, or **None**) |

Choose **Read only**. For less access, choose **Custom** and grant **Read Only** on:

| Resource | Without it |
| :--- | :--- |
| API keys | Required |
| Workspaces | Only one workspace is covered (`PARTIAL COVERAGE`), and no workspace settings |
| Workspace members | No members or admin count |
| Budgets | No budget check |
| Organization members (organization keys only) | Users show as IDs, without names or emails |

Organization keys need an organization admin; workspace keys need a workspace or organization admin. Access level, scope and expiration cannot be changed later: create a new key and delete the old one.

```bash
export OPENROUTER_MANAGEMENT_KEY=...
go run ./cmd/provaud audit openrouter
```

### Anthropic

Create a Console [Admin API key](https://platform.claude.com/docs/en/manage-claude/admin-api-keys) (`sk-ant-admin01-...`) on the [Admin keys](https://platform.claude.com/keys/admin-keys) page.

<img src="docs/images/anthropic-keys.png" alt="Claude Console Keys menu, with Admin keys below API keys" width="800">

| Option | Choices |
| :--- | :--- |
| Name | Free text |
| [Expiration](https://platform.claude.com/docs/en/manage-claude/api-keys#key-expiration) | 3 hours, 1 day, 7 days, 30 days, a custom date, or **Never** (an organization policy can cap this). Cannot be changed later |
| Permissions | **None to choose** |

`provaud` only sends `GET` requests, but the key itself is **not read-only**: it can manage members, invites, workspaces and API keys. Give it a short expiry. If the Safety Cases API is available to your organization, the key can also read flagged messages and respond to cases.

You need the admin role in an organization; individual accounts cannot create Admin keys.

```bash
export ANTHROPIC_ADMIN_KEY=...
go run ./cmd/provaud audit anthropic
```

### OpenAI

Create an [Admin API key](https://platform.openai.com/settings/organization/admin-keys) (`sk-admin-...`): **Create new admin key**.

<img src="docs/images/openai-admin-keys.png" alt="OpenAI organization settings menu, with Admin keys" width="240">

| Option | Choices |
| :--- | :--- |
| Name | Free text |
| Permissions | Chosen at creation; pick read-only access |
| Expiration | Set one. The [API](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/admin_api_keys) allows up to 365 days, or none |

Only organization owners can create one. `provaud` only sends `GET` requests but cannot check what the key may do. OpenAI documents no way to edit a key's permissions or expiry, so to change them, create a new key and delete the old one.

```bash
export OPENAI_ADMIN_KEY=...
go run ./cmd/provaud audit openai
```

### All providers

Run `provaud audit` without a provider name to audit all configured targets (or all providers whose default environment variables are set when no config file is present).

## Terminal UI

```bash
provaud tui [target|provider] [flags]
```

A read-only viewer for the keys of every configured target (or the one you name). It audits each target in the background, so a slow or failing provider never blocks the others, and shows one tab per target plus an `All` tab. Keys: `tab`/`shift+tab` or `1`-`9` switch tabs, up/down move, `enter` or `d` opens the selected key, `c` opens the coverage view, `esc` goes back, `r` refreshes the tab (every target on `All`), `R` refreshes all, `q` quits. A refresh is a full audit, so it is limited to once per 15 seconds per target.

It needs a terminal on stdin and stdout, and takes `--config`, the threshold flags and `--usage-lookback-days` like `audit`. It keeps no snapshots or request database, so `--state`, `--state-dir` and `--json` are refused. Requests are still logged to the file described above, and nothing else is written to the terminal. It needs a window at least 90 columns wide. The key view shows every field (creator and owner resolved to names where the provider lists them), the key's spend limit and usage, and all of its findings. The coverage view shows, per target, whether the collection was partial and why, what the credential can never show, organization findings and the audit posture. Both scroll with up/down. Search, filter and sort are planned.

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

Singular and plural names work. `get` matches an ID first, then a name (or a user's email); a name shared by several IDs is an error that lists them. Both take `--config`, `--state`, `--state-dir`, `--usage-lookback-days` and `--json`. Without `--state`, they save nothing; with `--state`, they record runs and requests in `provaud.db` but still never save or compare snapshots.

## Flags

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--config FILE` | `$XDG_CONFIG_HOME/provaud/config.json` (if present) | JSON config file defining targets (`env://` secret references only) |
| `--stale-days N` | 30 | Flag keys idle for more than N days |
| `--max-age-days N` | 90 | Flag keys created more than N days ago |
| `--expiry-days N` | 14 | Flag keys expiring within N days |
| `--usage-lookback-days N\|max` | `max(90, stale-days + 3)` | Days of Anthropic usage history to read, or `max` (up to 364 days, from 2026-01-01), without changing `--stale-days`. Must be at least `stale-days + 3` or `max`. Each extra 31 days adds requests to both `/analytics/usage` and `/analytics/cost`. |
| `--state` | off | Save snapshots (`audit` only) and record runs and requests in `provaud.db` |
| `--state-dir DIR` | `$XDG_STATE_HOME/provaud`, else `~/.local/state/provaud` | Where snapshots and the request database are saved (requires `--state`) |
| `--json` | off | Print the full report as JSON |

The three threshold flags apply to `audit` only. Without `--state`, no snapshot or database is created; `audit` notes in text output that changes were not checked and omits `changes` from `--json`.

Exit codes: `0` the command ran (with or without findings), `1` it failed or `get` found nothing, `2` bad usage.

`PROVAUD_LOG_PATH` and `PROVAUD_LOG_LEVEL` (`debug`, `info`, `warn`, `error`) control the local log, which is always written (even without `--state`) and defaults to `provaud.log` in the default state directory.

With `--state`, every run and provider request is recorded in `provaud.db` in the state directory, without headers, credentials or response bodies. `--state-dir` sets its location (and requires `--state`); without `--state-dir`, `PROVAUD_DB` can name another file (`PROVAUD_DB` is ignored unless `--state` is set).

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

CI also runs the race detector, a linter and a vulnerability scan. See [ARCHITECTURE.md](ARCHITECTURE.md) for how the CLI works today, [PLAN.md](PLAN.md) for the design, and [CLAUDE.md](CLAUDE.md) for the working rules.
