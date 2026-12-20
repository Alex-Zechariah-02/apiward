// The shared policytest request vectors answered through the package's own
// verifier and handler: token validity times under the default clock skew,
// and declared body lengths under an operation's limit and the global
// ceiling.
// The handler vectors also cover a checked field named in Connection and
// an Upgrade field by protocol version.

package pipeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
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

// A checked field named in Connection is refused; without a body schema the
// operation declares none, so the same request is forwarded.
func TestConnectionVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range policytest.Connections() {
		op := public(http.MethodGet, "/a/x")
		r := httptest.NewRequest(http.MethodGet, "/a/x", nil)
		if tc.Body {
			op = public(http.MethodPost, "/a/x")
			op.Body = &policy.BodyRule{MaxBytes: 1024, Schema: json.RawMessage(`{"type":"object","additionalProperties":true}`)}
			r = httptest.NewRequest(http.MethodPost, "/a/x", strings.NewReader(`{}`))
			r.Header.Set("Content-Type", "application/json")
		}
		for _, field := range tc.Fields {
			r.Header.Add("Connection", field)
		}
		s := setup{ops: []policy.Operation{op}, limits: Limits{}}
		rec, records, _ := exchange(t, s, r)
		if tc.Refused {
			if rec.Code != http.StatusBadRequest || last(records)["reason"] != "connection_nominated" {
				t.Errorf("%s: %d, last record %v", tc.Name, rec.Code, last(records))
			}
		} else if rec.Code != http.StatusOK {
			t.Errorf("%s: %d, want 200", tc.Name, rec.Code)
		}
	}
}

// Upgrade is refused in HTTP/1.1 and ignored in HTTP/1.0 (RFC 9110 section
// 7.8).
func TestUpgradeVectors(t *testing.T) {
	t.Parallel()
	s := setup{ops: []policy.Operation{public(http.MethodGet, "/a/x")}, limits: Limits{}}
	for _, tc := range policytest.Upgrades() {
		r := httptest.NewRequest(http.MethodGet, "/a/x", nil)
		r.Proto = "HTTP/1." + strconv.Itoa(tc.Minor)
		r.ProtoMajor = 1
		r.ProtoMinor = tc.Minor
		if tc.Value != "" {
			r.Header.Set("Upgrade", tc.Value)
		}
		want := http.StatusOK
		if tc.Refused {
			want = http.StatusBadRequest
		}
		if rec, _, _ := exchange(t, s, r); rec.Code != want {
			t.Errorf("%s: %d, want %d", tc.Name, rec.Code, want)
		}
	}
}
