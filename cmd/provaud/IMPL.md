# Command entry point

[main.go](main.go) creates a context canceled by an interrupt, passes arguments, environment access and process streams to `cli.Run` (or to `tui.Main` when the first argument is `tui`), stops signal notification, and exits with the returned code. `cli` and `tui` are siblings; neither imports the other. Keep process setup here and command behavior in [internal/cli](../../internal/cli/IMPL.md). The entry point has no package tests. CLI tests invoke `Run` directly with injected streams and dependencies.

See [Architecture](../../ARCHITECTURE.md).
