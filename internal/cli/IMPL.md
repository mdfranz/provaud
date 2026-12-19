# CLI implementation

[cli.go](cli.go) parses interleaved flags and positional arguments, selects targets, and manages the run log and state store. `Run` takes an injectable `Env` and returns the exit status. `execute` opens an `app.Session` (logging and run ID), routes to the app, and formats single or multiple target results. It starts and finishes a database run record only with `--state`, and passes a snapshot directory to the app only for an audit with state enabled. An omitted audit selector takes the multi-target path even with one target.

| Exit code | Meaning |
| --- | --- |
| 0 | Help or successful collection and output. Audit findings alone do not affect the code. |
| 1 | Config, state, collection, or output failure, including a failed target in a multi-target run, or a missing or ambiguous `get` match. |
| 2 | Invalid command, flags, or arguments, including an unknown selector in implicit mode. |

[format.go](format.go) renders audit reports, key tables (an OWNER column for every provider; the owner is the reported owner resolved to an email or name, falling back to its ID, and only OpenRouter falls back to the creator, so other keys without a reported owner show "-"), coverage and snapshot diffs. [inventory.go](inventory.go) projects the same report into inventory rows. `match` gives ID matches precedence across all selected targets and groups rows with the same ID. For users it also checks the email field. Multiple distinct IDs matched by name are ambiguous. A failed target prevents a definitive no-match result. JSON inventory output is an array of target results even for one target.

Tests exercise parsing and output via `Run`, including provider fixtures, mixed target outcomes, snapshot baselines, and SQLite recording. See [README](../../README.md) for command usage and [Architecture](../../ARCHITECTURE.md) for the command flow.
