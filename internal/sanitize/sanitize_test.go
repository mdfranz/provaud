package sanitize

import "testing"

func TestText(t *testing.T) {
	for _, tc := range []struct {
		in    string
		limit int
		want  string
	}{
		{"plain", 10, "plain"},
		{"a\x1b[31mred", 20, "a[31mred"},
		{"a\nb\tc", 10, "a b c"},
		{"a\u202eb\u200bc\x00\u009b", 10, "abc"},
		{"abcdef", 3, "abc…"},
		{"abc", 3, "abc"},
		{"a\xffb", 10, "a�b"},
	} {
		if got := Text(tc.in, tc.limit); got != tc.want {
			t.Errorf("Text(%q, %d) = %q, want %q", tc.in, tc.limit, got, tc.want)
		}
	}
}
