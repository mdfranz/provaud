# Secrets implementation

[secrets.go](secrets.go) validates environment references and resolves them through an injected environment reader. `ValidateRef` checks syntax before any lookup. `Resolve` trims the environment value and rejects missing or empty values. Only the environment reference scheme is implemented.

`Secret` redacts formatting, JSON and structured logging. Keep calls to `Reveal` at points that require the value, such as provider authentication or explicit redaction checks. [secrets_test.go](secrets_test.go) covers resolution and redaction. See [Architecture](../../ARCHITECTURE.md).
