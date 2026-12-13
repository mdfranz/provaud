// Package secrets resolves secret references and keeps their values from
// leaking into logs, errors and JSON.
package secrets

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

const redacted = "[redacted]"

// Secret holds a credential. Every formatting and encoding path redacts it;
// Reveal is the only way to read the value.
type Secret struct{ value string }

// New wraps a value.
func New(value string) Secret { return Secret{value: value} }

// Reveal returns the value.
func (s Secret) Reveal() string { return s.value }

// String implements fmt.Stringer.
func (Secret) String() string { return redacted }

// Format implements fmt.Formatter so that no verb prints the value.
func (Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// MarshalJSON implements json.Marshaler.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// ValidateRef checks that ref is a supported secret reference URI without
// resolving it or echoing invalid values.
func ValidateRef(ref string) error {
	_, _, err := parseRef(ref)
	return err
}

// Resolve reads the secret that ref points at. Only env:// is supported.
// Errors never include ref's value part unless it is a well-formed reference,
// so a literal secret passed by mistake is not echoed.
func Resolve(ref string, getenv func(string) string) (Secret, error) {
	_, name, err := parseRef(ref)
	if err != nil {
		return Secret{}, err
	}
	value := strings.TrimSpace(getenv(name))
	if value == "" {
		return Secret{}, fmt.Errorf("environment variable %s is not set", name)
	}
	return New(value), nil
}

func parseRef(ref string) (string, string, error) {
	scheme, name, ok := strings.Cut(ref, "://")
	if !ok || !isScheme(scheme) {
		return "", "", errors.New("secret reference must be a URI such as env://NAME")
	}
	if scheme != "env" {
		return "", "", fmt.Errorf("secret reference scheme %q is not supported", scheme)
	}
	if !isEnvName(name) {
		return "", "", errors.New("env:// secret reference must name a valid environment variable")
	}
	return scheme, name, nil
}

func isScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if c < 'a' || c > 'z' {
				return false
			}
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isEnvName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && c != '_' {
				return false
			}
			continue
		}
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}
