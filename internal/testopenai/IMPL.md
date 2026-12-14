# OpenAI test server

[testopenai.go](testopenai.go) provides `New`, configurable inventory maps, cursor paging and request capture via `Requests`. The server can reject listings against archived projects, so the app tests can check that collection skips them. Configure project keys, Admin keys, users and service accounts independently to exercise reconciliation.

The client and CLI tests use this package. Use placeholders in all fixtures. See [Architecture](../../ARCHITECTURE.md).
