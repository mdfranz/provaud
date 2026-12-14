# provaud

A read-only audit of LLM provider API keys. It flags risky keys and reports what changed since the last run. OpenRouter and Anthropic are supported.

## Quick start

Needs Go 1.26.12 or later (older versions download it automatically), a C compiler (the SQLite driver uses cgo, so `CGO_ENABLED=0` builds cannot run an audit) and an OpenRouter [management key](https://openrouter.ai/settings/management-keys). Give the key **Read Only** access to API keys and Workspaces.

```bash
export OPENROUTER_MANAGEMENT_KEY=...
go run ./cmd/provaud audit openrouter
```

For Anthropic, set a Console [Admin API key](https://platform.claude.com/docs/en/manage-claude/admin-api-keys) (`sk-ant-admin01-...`). `provaud` only sends `GET` requests, but the key itself is **not read-only**, so give it a short expiry.

```bash
export ANTHROPIC_ADMIN_KEY=...
go run ./cmd/provaud audit anthropic
```

Run `provaud audit` without a provider name to audit all configured targets (or all providers whose default environment variables are set when no config file is present).

## Flags

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--config FILE` | `$XDG_CONFIG_HOME/provaud/config.json` (if present) | JSON config file defining targets (`env://` secret references only) |
| `--stale-days N` | 30 | Flag keys idle for more than N days |
| `--max-age-days N` | 90 | Flag keys created more than N days ago |
| `--expiry-days N` | 14 | Flag keys expiring within N days |
| `--state-dir DIR` | `$XDG_STATE_HOME/provaud`, else `~/.local/state/provaud` | Where snapshots and the request database are saved |
| `--json` | off | Print the full report as JSON |

Exit codes: `0` the audit ran (with or without findings), `1` it failed, `2` bad usage.

`PROVAUD_LOG_PATH` and `PROVAUD_LOG_LEVEL` (`debug`, `info`, `warn`, `error`) control the local log, which defaults to `provaud.log` in the default state directory.

Every run and provider request is recorded in `provaud.db` in the state directory, without headers, credentials or response bodies. `--state-dir` sets its location; without the flag, `PROVAUD_DB` can name another file.

## Findings

| Provider | Key findings |
| :--- | :--- |
| OpenRouter | `stale`, `no-expiry`, `expiring`, `no-limit`, `old`, `byok-uncapped`, `duplicate-name`, `disabled`, `expired` |
| Anthropic | `stale`, `no-expiry`, `expiring`, `old`, `duplicate-name`, `inactive`, `expired` |

The Anthropic report also has posture findings about the account and the audit key.

## What it cannot see

- Anthropic does not report when a key was last used. `provaud` infers it from daily usage analytics (at least 90 days of history), which lag 4 to 24 hours. A key is called stale only when that data covers the whole idle period, judged as of the time the data reaches (`covered_through`). Cost per key is omitted when the cost data is incomplete.
- Anthropic Admin API keys are not listed, and there are no per-key spend limits.
- A workspace-scoped OpenRouter key covers only its own workspace; the report says `PARTIAL COVERAGE`. Use an organization-scoped key to cover every workspace.
- Personal and organization accounts need separate runs. Give each its own `--state-dir`.
- OpenRouter does not list management keys and has no audit log.
- Keys created and deleted between two runs are missed.

Reports contain key names, IDs and masked hints. Do not paste them into issues or pull requests.

## Development

```bash
go build ./... && go vet ./... && go test ./... && gofmt -l .
```

CI also runs the race detector, a linter and a vulnerability scan. See [PLAN.md](PLAN.md) for the design and [CLAUDE.md](CLAUDE.md) for the working rules.
