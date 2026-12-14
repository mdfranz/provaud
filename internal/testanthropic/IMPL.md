# Anthropic test server

[testanthropic.go](testanthropic.go) provides a configurable HTTP server for organization, keys, workspaces, users, invites, rate limits, compliance settings and analytics. `New` registers server cleanup. Customize fixtures and page sizes to exercise coverage and pagination, and use `Requests` to inspect what the client sent.

Provider and CLI tests use this package. Use placeholders in all fixtures. See [Architecture](../../ARCHITECTURE.md).
