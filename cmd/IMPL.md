# Command implementations

[provaud](provaud/IMPL.md) is the only executable. Its entry point wires up cancellation and process streams before calling [the CLI package](../internal/cli/IMPL.md).

See [Architecture](../ARCHITECTURE.md) for the full command flow.
