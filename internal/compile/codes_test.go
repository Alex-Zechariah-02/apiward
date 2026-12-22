// The code texts are the wire form clients and the Dashboard read: each is
// a short lowercase token and no two are equal.

package compile

import (
	"regexp"
	"testing"
)

func TestCodes(t *testing.T) {
	t.Parallel()
	text := regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	seen := map[string]bool{}
	for _, code := range Codes() {
		if !text.MatchString(code) {
			t.Errorf("code text %q is not a lowercase token", code)
		}
		if seen[code] {
			t.Errorf("code text %q repeats", code)
		}
		seen[code] = true
	}
}
