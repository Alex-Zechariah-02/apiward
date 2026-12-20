// The shared policytest request vectors answered through the package's own
// verifier and handler: token validity times under the default clock skew,
// and declared body lengths under an operation's limit and the global
// ceiling.

package pipeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/policy/policytest"
)

// The token vectors hold under the default clock skew: a nil ClockSkew in
// the trust configuration selects it.
func TestTokenVectors(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(path, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := testTrust(issuertest.Name, issuertest.Audience, path)
	trust.ClockSkew = nil
	v, err := LoadVerifier(trust)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range policytest.Tokens() {
		changes := map[string]any{"exp": fixedNow.Add(tc.Exp).Unix()}
		if tc.HasNotBefore {
			changes["nbf"] = fixedNow.Add(tc.NotBefore).Unix()
		}
		token := issuer.Token(t, claimsAt(changes))
		_, reason := authenticate(v, []string{"Bearer " + token}, fixedNow)
		if reason != tc.Reason {
			t.Errorf("%s: reason %q, want %q", tc.Name, reason, tc.Reason)
		}
	}
}

// A declared body length is bounded by the operation's limit and the
// global ceiling, whichever is smaller.
func TestCeilingVectors(t *testing.T) {
	t.Parallel()
	body := func(n int64) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/a/x", strings.NewReader(`{"a":"`+strings.Repeat("x", int(n-8))+`"}`))
		r.Header.Set("Content-Type", "application/json")
		return r
	}
	for _, tc := range policytest.Ceilings() {
		op := public(http.MethodPost, "/a/x")
		op.Body = &policy.BodyRule{MaxBytes: tc.Limit, Schema: json.RawMessage(`{"type":"object","additionalProperties":true}`)}
		s := setup{ops: []policy.Operation{op}, limits: Limits{}}
		want := http.StatusOK
		if !tc.Fits {
			want = http.StatusRequestEntityTooLarge
		}
		if rec, _, _ := exchange(t, s, body(tc.Length)); rec.Code != want {
			t.Errorf("%s: limit %d, body of %d bytes: %d, want %d", tc.Name, tc.Limit, tc.Length, rec.Code, want)
		}
	}
}
