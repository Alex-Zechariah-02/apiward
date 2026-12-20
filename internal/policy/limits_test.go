// Clipping of untrusted text: bounded length, never a split UTF-8 sequence.

package policy

import (
	"errors"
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

// The reserved series label is refused as an API ID or an endpoint ID of a
// new draft change, at the member path of its first use.
func TestCheckReserved(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		p     Policy
		field string
	}{
		{"api", Policy{APIs: []API{{ID: "a"}, {ID: Unrouted}}}, "apis[1].id"},
		{"operation", Policy{Operations: []Operation{{ID: Unrouted}}}, "operations[0].id"},
		{"neither", Policy{}, ""},
	} {
		err := c.p.CheckReserved()
		if c.field == "" {
			if err != nil {
				t.Errorf("%s: %v, want nil", c.name, err)
			}
			continue
		}
		refused, ok := errors.AsType[*PolicyError](err)
		if !ok || refused.Code != CodeInvalidValue || refused.Field != c.field {
			t.Errorf("%s: %v, want %s at %s", c.name, err, CodeInvalidValue, c.field)
		}
	}
}
