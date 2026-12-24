// Canonical request paths: encoded dots, slashes, backslashes and NUL are
// refused wherever they sit in the path.

package compile

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// An escape whose meaning could differ upstream is refused in either letter
// case, also after a harmless escape earlier in the path.
func TestCanonicalPathRefusesBannedEscapes(t *testing.T) {
	for _, tc := range []struct {
		escaped string
		ok      bool
	}{
		{"/a/b.c", true},
		{"/a%41", true},
		{"/a/b%2ec", false},
		{"/a/b%2Ec", false},
		{"/a/b%2fc", false},
		{"/a%41%2ec", false},
		{"/a%41%5cc", false},
		{"/a%41%00c", false},
	} {
		u, err := url.Parse(tc.escaped)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := CanonicalPath(&http.Request{URL: u}); ok != tc.ok {
			t.Errorf("%s: accepted %v, want %v", tc.escaped, ok, tc.ok)
		}
	}
}

// Narrows agrees with matching: other narrows governed exactly when a path of
// other that governed serves alone goes to other once both exist.
func TestNarrowsFollowsMatching(t *testing.T) {
	t.Parallel()
	targets := []string{"/", "/*", "/a", "/a/", "/a/*", "/ab", "/a/b", "/a/b/*", "/a/b/c", "/a/bc/*"}
	serves := func(path string, targets ...string) string {
		p := policy.Policy{
			SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
			Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "u"}},
		}
		for _, target := range targets {
			id := "o" + strings.NewReplacer("/", "-", "*", "x").Replace(target)
			p.Operations = append(p.Operations, policy.Operation{ID: id, API: "a", Method: http.MethodGet, Target: target, Access: "allow", Auth: "none"})
		}
		g, err := Compile(p, 1, time.Time{}, policy.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		_, rule := g.Match(path, http.MethodGet, Inbound{})
		if rule == nil {
			return ""
		}
		return rule.Operation()
	}
	for _, governed := range targets {
		for _, other := range targets {
			if other == governed {
				continue
			}
			path := strings.Replace(other, "*", "leaf", 1)
			taken := serves(path, governed) != "" && serves(path, governed, other) == serves(path, other)
			if got := Narrows(governed, other); got != taken {
				t.Errorf("Narrows(%q, %q) = %v, want %v as %s is matched", governed, other, got, taken, path)
			}
		}
	}
}
