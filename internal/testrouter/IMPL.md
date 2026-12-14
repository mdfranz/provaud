# OpenRouter test server

[testrouter.go](testrouter.go) provides `New`, configurable workspace and key responses, membership and budget fixtures, paged offsets and injectable `Failure` responses. Use `Requests` to inspect method, path and query behavior. The server supports both organization and workspace-limited collection scenarios.

The client and CLI tests use this package. Use placeholders in all fixtures. See [Architecture](../../ARCHITECTURE.md).
