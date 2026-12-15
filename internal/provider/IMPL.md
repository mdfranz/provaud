# Shared provider implementation

[http.go](http.go) defines `Client.Get`, HTTP `Options`, `APIError`, and the GET-only transport. Redirects are disabled. Each attempt has a 30-second default timeout, a 16 MiB body limit and a context-carried attempt number. A request can try up to four times on transport or body-read errors, HTTP 429, or 5xx responses. Delay uses exponential backoff and honors a numeric `Retry-After` up to a 30-second cap. HTTP 200 is decoded as JSON and other statuses return a structured error. `errorMessage` reads `error.message` or a bare `error` string, never the raw body, and `redactKey` drops the credential and any word that looks like a masked copy of it.

Pagination belongs to each protocol adapter. Require progress and valid envelopes, enforce page ceilings and reject duplicate or empty identifiers where the protocol provides stable IDs. Offset listing has overlap and count checks. Cursor listing checks that the cursor or token advances. See the [Anthropic](anthropic/IMPL.md), [OpenAI](openai/IMPL.md), and [OpenRouter](openrouter/IMPL.md) guides for their specific rules.

[capabilities.go](capabilities.go) defines `TargetMeta` and optional container, principal/invite, and spend-control interfaces used by collectors that can supply those records.

## Adding a provider

1. Add wire types and typed reads in a provider package. Use `NewClient` for authentication, GET policy and retries, and apply the provider's paging and sanitization rules.
2. Register the provider and its implicit credential reference in [config](../config/IMPL.md). Add a collector and its dispatch case in [app](../app/IMPL.md). Normalize observed fields and make gaps explicit.
3. Exercise paging, coverage and end-to-end CLI output against a fake HTTP server. Update the usage and implementation docs to cover the supported behavior.

[http_test.go](http_test.go) covers method refusal, retry timing and redaction. See [Architecture](../../ARCHITECTURE.md).
