// The shared request filter: the reference matches in any case, and the
// first invalid filter is named.

package monitor

import (
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestFilterIgnoresReferenceCase(t *testing.T) {
	t.Parallel()
	filter, bad := ParseFilter(func(name string) string {
		if name == "ref" {
			return "ABC-0001"
		}
		return ""
	})
	if bad != "" {
		t.Fatalf("ref ABC-0001: named %q", bad)
	}
	if !filter.Match("abc-0001", "", "", "") {
		t.Error("ref abc-0001 did not match")
	}
	if filter.Match("abc-0002", "", "", "") {
		t.Error("ref abc-0002 matched")
	}
}

func TestParseFilterNamesTheFirstInvalidFilter(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name  string
		value string
		want  string
	}{
		{"decision", "maybe", "decision"},
		{"ref", strings.Repeat("a", policy.MaxIDLength+1), "ref"},
	} {
		_, bad := ParseFilter(func(key string) string {
			if key == c.name {
				return c.value
			}
			return ""
		})
		if bad != c.want {
			t.Errorf("%s %q: named %q, want %q", c.name, c.value, bad, c.want)
		}
	}
}
