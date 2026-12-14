# Logging implementation

[logging.go](logging.go) resolves the log path, opens an append-only JSON `slog` handler, and creates the run ID. Logging is enabled for collection with or without `--state`. `Transport` wraps the HTTP transport and logs request method, host, path, query, duration and status or error. It does not read headers or bodies. The app adds target and provider fields to the run logger before wrapping the transport.

There are no package tests. The CLI tests exercise log creation and request records. See [Architecture](../../ARCHITECTURE.md) and [store](../store/IMPL.md) for the separate SQLite request recorder.
