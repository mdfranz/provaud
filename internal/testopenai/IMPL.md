# OpenAI test server

[testopenai.go](testopenai.go) provides `New`, configurable inventory maps, cursor paging and request capture via `Requests`. The server can reject listings against archived projects, so the app tests can check that collection skips them. `Cases` holds the safety cases the org owns. Lookups accept only `SafetyKey`; `Key` and `NoScopeKey` get the real API's 403, sent as a bare `error` string as that endpoint does. Configure project keys, Admin keys, users and service accounts independently to exercise reconciliation.

The client and CLI tests use this package. Use placeholders in all fixtures. See [Architecture](../../ARCHITECTURE.md).
