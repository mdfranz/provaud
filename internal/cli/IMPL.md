# CLI implementation

[cli.go](cli.go) parses interleaved flags and positional arguments, selects targets, and manages the run log and state store. `Run` takes an injectable `Env` and returns the exit status. `execute` opens logging, routes to the app, and formats single or multiple target results. It starts and finishes a database run record only with `--state`, and passes a snapshot directory to the app only for an audit with state enabled. An omitted audit selector takes the multi-target path even with one target.

| Exit code | Meaning |
| --- | --- |
| 0 | Help or successful collection and output. Audit findings alone do not affect the code. |
| 1 | Config, state, collection, or output failure, including a failed target in a multi-target run, or a missing or ambiguous `get` match. |
| 2 | Invalid command, flags, or arguments, including an unknown selector in implicit mode. |

[cases.go](cases.go) prints safety case lookups as a target/result table followed by the owned case's fields, or JSON. `list … cases` and a malformed case ID are usage errors.

[format.go](format.go) renders audit reports, key tables, coverage and snapshot diffs. [inventory.go](inventory.go) projects the same report into inventory rows. `match` gives ID matches precedence across all selected targets and groups rows with the same ID. For users it also checks the email field. Multiple distinct IDs matched by name are ambiguous. A failed target prevents a definitive no-match result. JSON inventory output is an array of target results even for one target.

Tests exercise parsing and output via `Run`, including provider fixtures, mixed target outcomes, snapshot baselines, and SQLite recording. See [README](../../README.md) for command usage and [Architecture](../../ARCHITECTURE.md) for the command flow.
