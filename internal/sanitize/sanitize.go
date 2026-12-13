// Package sanitize cleans untrusted text returned by providers before it is
// stored, logged or displayed.
package sanitize

import (
	"strings"
	"unicode"
)

// MaxLen is the default rune limit for a remote string.
const MaxLen = 256

// Text removes terminal control sequences' lead characters, bidirectional and
// other invisible format characters, turns line breaks and tabs into spaces,
// and truncates to limit runes.
func Text(s string, limit int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "�") {
		switch {
		case r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			continue
		}
		if n == limit {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
