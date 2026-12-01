// Clipping of untrusted text: bounded length, never a split UTF-8 sequence.

package policy

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClip(t *testing.T) {
	cases := []struct {
		name, text, want string
	}{
		{"short text unchanged", "orders", "orders"},
		{"exactly the limit unchanged", strings.Repeat("a", ClipBytes), strings.Repeat("a", ClipBytes)},
		{"long text cut at the limit", strings.Repeat("a", ClipBytes+44), strings.Repeat("a", ClipBytes) + "…"},
		{"sequence across the limit kept whole", strings.Repeat("a", ClipBytes-1) + "é" + strings.Repeat("a", 10), strings.Repeat("a", ClipBytes-1) + "…"},
		{"sequence ending at the limit kept", strings.Repeat("a", ClipBytes-2) + "é" + "b", strings.Repeat("a", ClipBytes-2) + "é" + "…"},
	}
	for _, c := range cases {
		got := Clip(c.text)
		if got != c.want || !utf8.ValidString(got) {
			t.Errorf("%s: got %q", c.name, got)
		}
	}
}
