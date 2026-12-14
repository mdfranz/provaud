# Text sanitization

[sanitize.go](sanitize.go) defines `Text`. It repairs invalid UTF-8, replaces line breaks and tabs with spaces, removes control and Unicode format characters, and truncates by rune count with an ellipsis. The shared default limit is 256 runes. This is text cleanup, so callers handle credential redaction separately.

[sanitize_test.go](sanitize_test.go) covers untrusted inputs and truncation. See [Architecture](../../ARCHITECTURE.md).
