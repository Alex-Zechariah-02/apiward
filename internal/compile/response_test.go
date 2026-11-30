// Response header rules: which settings an API may ask for and which headers it may not remove.

package compile

import (
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// TestCompileResponseSettings accepts each frame and referrer value the
// grammar defines, writes it as its header, and refuses any other value.
func TestCompileResponseSettings(t *testing.T) {
	for _, tc := range []struct {
		frame, referrer string
		header, value   string
	}{
		{"deny", "", "X-Frame-Options", "DENY"},
		{"sameorigin", "", "X-Frame-Options", "SAMEORIGIN"},
		{"", "no-referrer", "Referrer-Policy", "no-referrer"},
		{"", "strict-origin-when-cross-origin", "Referrer-Policy", "strict-origin-when-cross-origin"},
	} {
		rule, err := compileResponse(&policy.ResponseHeaders{Frame: tc.frame, Referrer: tc.referrer}, 0)
		if err != nil {
			t.Errorf("frame %q, referrer %q: %v", tc.frame, tc.referrer, err)
			continue
		}
		h := http.Header{}
		rule.Apply(h, false)
		if got := h.Get(tc.header); got != tc.value {
			t.Errorf("frame %q, referrer %q: %s %q, want %q", tc.frame, tc.referrer, tc.header, got, tc.value)
		}
	}
	for _, h := range []policy.ResponseHeaders{{Frame: "allow-from"}, {Frame: "DENY"}, {Referrer: "unsafe-url"}} {
		if _, err := compileResponse(&h, 0); err == nil {
			t.Errorf("%+v accepted", h)
		}
	}
}

// TestCompileResponseKeepsFraming refuses to remove a header that frames the
// response, in any spelling, and removes an ordinary one.
func TestCompileResponseKeepsFraming(t *testing.T) {
	for _, name := range []string{"Content-Length", "transfer-encoding", "CONNECTION"} {
		if _, err := compileResponse(&policy.ResponseHeaders{Remove: []string{name}}, 0); err == nil {
			t.Errorf("removing %s accepted", name)
		}
	}
	rule, err := compileResponse(&policy.ResponseHeaders{Remove: []string{"X-Powered-By"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{"X-Powered-By": {"x"}}
	rule.Apply(h, false)
	if h.Get("X-Powered-By") != "" {
		t.Error("X-Powered-By kept")
	}
}
