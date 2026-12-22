// The shared policytest rule cases answered by the gateway: the token header
// and claims, the content codings and the rate decisions.

package pipeline

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/policy/policytest"
)

// vectorVerifier trusts the test issuer's key under the ID of the header cases.
func vectorVerifier(t *testing.T) *Verifier {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(path, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := testTrust(issuertest.Name, issuertest.Audience, path)
	trust.Keys = []VerificationKey{{Kid: "k1", PublicKeyFile: path}}
	v, err := LoadVerifier(trust)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestHeaderVectors(t *testing.T) {
	t.Parallel()
	v := vectorVerifier(t)
	payload := policytest.Claims(issuertest.Name, issuertest.Audience, fixedNow)[0].Payload
	for _, tc := range policytest.Headers() {
		token := issuer.SignRaw(tc.Members, payload)
		if _, reason := authenticate(v, []string{"Bearer " + token}, fixedNow); reason != tc.Reason {
			t.Errorf("%s: reason %q, want %q", tc.Name, reason, tc.Reason)
		}
	}
}

func TestClaimVectors(t *testing.T) {
	t.Parallel()
	v := vectorVerifier(t)
	for _, tc := range policytest.Claims(issuertest.Name, issuertest.Audience, fixedNow) {
		got, reason := v.verify(issuer.SignRaw(`{"alg":"RS256","kid":"k1"}`, tc.Payload), fixedNow)
		if reason != tc.Reason || got.subject != tc.Subject || !slices.Equal(got.roles, tc.Roles) {
			t.Errorf("%s: subject %q, roles %q, reason %q, want %q, %q, %q", tc.Name, got.subject, got.roles, reason, tc.Subject, tc.Roles, tc.Reason)
		}
	}
}

func TestCodingVectors(t *testing.T) {
	t.Parallel()
	op := public(http.MethodPost, "/a/x")
	op.Body = &policy.BodyRule{MaxBytes: 1024, Schema: json.RawMessage(`{"type":"object","additionalProperties":true}`)}
	for _, tc := range policytest.Codings() {
		r := httptest.NewRequest(http.MethodPost, "/a/x", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		for _, field := range tc.Fields {
			r.Header.Add("Content-Encoding", field)
		}
		want := http.StatusOK
		if !tc.Accepted {
			want = http.StatusUnsupportedMediaType
		}
		if rec, _, _ := exchange(t, setup{ops: []policy.Operation{op}}, r); rec.Code != want {
			t.Errorf("%s: %d, want %d", tc.Name, rec.Code, want)
		}
	}
}

func TestRateVectors(t *testing.T) {
	t.Parallel()
	decisions := map[rateDecision]string{rateAdmitted: policytest.Admitted, rateExceeded: policytest.Exceeded, rateNoCapacity: policytest.NoCapacity}
	for _, tc := range policytest.Rates() {
		l := NewLimiter(policy.DefaultRateCounters)
		rule := quota(int64(tc.Count), tc.Window.Milliseconds())
		admit := func(key string, at int64) (string, int64) {
			decision, wait := l.admit(counterKey{operation: "read", keyType: "subject", key: key}, rule, nil, at)
			return decisions[decision], wait
		}
		for i := range tc.Fill {
			if decision, _ := admit(policytest.FillKey(i), policytest.RateStart); decision != policytest.Admitted {
				t.Fatalf("%s: fill key %d: %s", tc.Name, i, decision)
			}
		}
		for i, step := range tc.Steps {
			decision, wait := admit(step.Key, policytest.RateStart+step.At.Milliseconds())
			if decision != step.Decision || decision == policytest.Exceeded && wait != step.Wait {
				t.Errorf("%s: step %d: %s after %d s, want %s after %d s", tc.Name, i, decision, wait, step.Decision, step.Wait)
			}
		}
	}
}
