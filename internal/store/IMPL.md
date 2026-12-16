# Store implementation

[state.go](state.go) defines `StateStore`, `Run`, `RequestRecord` and database path resolution. The CLI uses this store only with `--state`. `DBPath` checks the explicit state directory, then `PROVAUD_DB`, then the default state location. [sqlite.go](sqlite.go) implements the interface, including backfilling the organization on a target's earlier request records after discovery. [migrations.go](migrations.go) creates the migration ledger, applies new migrations in transactions and rejects a schema newer than the binary supports. The first migration creates `runs` and `requests`.

[recorder.go](recorder.go) wraps each HTTP attempt. `RecordingTransport` writes transport failures immediately and counts response bytes until body close for a response with a body. It captures method, host, path, raw query, status and timing without persisting headers or body content. Recording is best effort and uses a bounded context independent of request cancellation.

[snapshots.go](snapshots.go) holds versioned JSON history (v2, backward-compatible when reading v1) storing normalized keys, principals and coverage under a provider and target directory. `Latest` loads and validates the latest published file by name. `Save` syncs a private temporary file before renaming it to a unique history file. App code owns capture, carry-forward and comparison rules.

Package tests cover recorder behavior, snapshot round-trip and version compatibility, and SQLite migrations and records. [CLI snapshot tests](../cli/snapshots_test.go) cover baseline and carry-forward behavior. See [Architecture](../../ARCHITECTURE.md).
