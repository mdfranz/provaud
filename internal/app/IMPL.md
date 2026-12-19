# App implementation

[audit.go](audit.go) dispatches through `AuditTarget` and aggregates independent target results in `AuditTargets`. `checkExpectedOrg` rejects a mismatch or a configured expectation for a provider that cannot report its organization. [session.go](session.go) opens the request log, makes the run ID and returns the base `Options` for a front end (`OpenSession`), and `Finish` records the outcome and closes the log; `cli` and `tui` share it. [openrouter.go](openrouter.go) defines `Options` and `wrapTransport`, which installs logging and optionally request recording.

| File | What to change here |
| --- | --- |
| [openrouter.go](openrouter.go) | `AuditOpenRouter` collects and normalizes keys. A first-page workspace 403 falls back to the credential's workspace. A failure after paging starts is an error. |
| [openrouter_org.go](openrouter_org.go) | Workspace settings, budgets, membership and owner enrichment. Organization membership takes precedence over workspace membership for orphan checks when available. |
| [anthropic.go](anthropic.go) | `AuditAnthropic`, key normalization, key lifecycle checks and compliance posture. |
| [anthropic_org.go](anthropic_org.go) | Organization collections and checks. A refused optional read adds a gap and limits dependent checks. |
| [anthropic_usage.go](anthropic_usage.go) | `applyUsage` infers last use from attributed usage buckets and attaches cost only for a complete cost window. The default is at least 90 days where available, with a floor of the stale threshold plus three days and a cap of 364 days. |
| [openai.go](openai.go) | `AuditOpenAI`, key normalization and checks. Deduplicates Admin list entries against project keys and keeps unmatched non-Admin entries as unknown. |
| [openai_owners.go](openai_owners.go) | Builds principals from organization members, active-project service accounts, and inline owners on retained keys. |
| [snapshots.go](snapshots.go) | `carryForwardLastUsed` restores missing `last_used_at` values from the previous snapshot (never across organizations, partial snapshots, or disjoint workspaces); when it restores any, `snapshot` re-audits the keys with the provider's checker so findings match the restored value. `captureSnapshot` stores normalized key records (without per-key usage/cost), findings, and principals while checking/redacting credential values across all fields. `compareSnapshots` diffs configuration fields by stable key ID, skips incompatible coverage, and stays backward-compatible with v1 snapshots without treating `last_used_at` or findings as changes. An organization change aborts before a new snapshot is saved. |

## Checks and thresholds

CLI defaults and input validation live in [cli.go](../cli/cli.go). Configurable audit thresholds are 30 days idle, 90 days old, and 14 days to expiry by default. [checks.go](checks.go) defines shared check names, expiry and age helpers, and `audit`, which adds `duplicate-name` across named, non-deleted and non-archived keys and orders findings by severity.

| Where | Checks and decisions |
| --- | --- |
| [checks.go](checks.go) | OpenRouter's `disabled`, `expired`, `stale`, `no-expiry`, `expiring`, `no-limit`, `byok-uncapped`, and `old`. A null last-use timestamp may mean use before the tracking cutoff rather than no use. |
| [openrouter_org.go](openrouter_org.go) | `orphaned` when the creator is absent from a readable membership list, `no-budget` when the workspace budget count is zero, and `excess-admins` above three workspace admins. |
| [anthropic.go](anthropic.go) | `inactive`, `expired`, `stale`, `no-expiry`, `expiring`, and `old`. Stale is measured at the analytics coverage cutoff and requires a full idle window. Posture findings are `admin-key-writable`, `compliance-api-disabled`, and `compliance-api-unknown`. |
| [anthropic_org.go](anthropic_org.go) | `default-workspace`, `orphaned`, `excess-admins` above three organization admins, and `stale-invite` for expired pending invites or invites pending over seven days. |
| [openai.go](openai.go) | `inactive`, `expired`, `stale`, `no-expiry`, `expiring`, `old`, and `excess-admin` above two active Admin keys. A stale finding needs a last-used timestamp. Posture reports `admin-key-unverified`. |

The app unit tests cover shared checking, Anthropic governance and usage, and snapshots. The [CLI tests](../cli/IMPL.md) run collectors against the fake providers and cover snapshot diffs and carry-forward.

See [Architecture](../../ARCHITECTURE.md).
