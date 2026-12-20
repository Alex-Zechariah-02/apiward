// The public request rules checked against the shared vectors the gateway
// and Fetch's built-in protection must answer alike.

package policy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/policy"
	"github.com/Alex-Zechariah-02/apiward/policy/policytest"
)

func TestTargetVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range policytest.Targets() {
		req := httptest.NewRequest(http.MethodGet, tc.Target, nil)
		if _, canonical := policy.CanonicalPath(req); canonical != tc.Canonical {
			t.Errorf("target %s: canonical %t, expected %t", tc.Target, canonical, tc.Canonical)
		}
	}
}

func TestBodyVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range policytest.Bodies() {
		if media := policy.IsJSONMedia(tc.Media); media != tc.MediaOK {
			t.Errorf("%s: media %t, expected %t", tc.Name, media, tc.MediaOK)
		}
		if _, reason := policy.DecodeJSON([]byte(tc.Data)); reason != tc.Reason {
			t.Errorf("%s: reason %q, expected %q", tc.Name, reason, tc.Reason)
		}
	}
}

func TestConnectionVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range policytest.Connections() {
		header := http.Header{}
		for _, field := range tc.Fields {
			header.Add("Connection", field)
		}
		if refused := policy.Nominated(header, nil, tc.Body); refused != tc.Refused {
			t.Errorf("%s: refused %t, expected %t", tc.Name, refused, tc.Refused)
		}
	}
}
