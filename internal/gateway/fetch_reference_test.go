// Fetch client identity headers discarded at ingress, and the separate
// network address under a port offset.

package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

func TestFetchIngressDiscardsClientIdentityHeaders(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, handler, f := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{})
	forge := func(request *http.Request) {
		request.Header.Set("X-Request-Id", "client-value")
		request.Header.Set("X-Gateway-Subject", "forged")
		request.Header.Set("X-Gateway-Extra", "forged")
	}
	for _, test := range []struct {
		method string
		status int
	}{
		{"CONNECT", http.StatusBadRequest},
		{"POST", http.StatusRequestEntityTooLarge},
	} {
		request := httptest.NewRequest(test.method, "http://gateway/a/x", nil)
		request.RequestURI = "/a/x"
		if test.method == "POST" {
			request.ContentLength = pipeline.DefaultMaxBody + 1
		}
		forge(request)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("ingress status: %d", response.Code)
		}
		id := response.Header().Get("X-Request-Id")
		if id == "" || id == "client-value" {
			t.Errorf("%s: the reply names request %q", test.method, id)
		}
	}
	// The same fields on an admitted request reach no upstream.
	request := httptest.NewRequest(http.MethodGet, "/a/x", nil)
	forge(request)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	handed := f.handed()
	if response.Code != http.StatusOK || len(handed) != 1 {
		t.Fatalf("admitted request: %d, %d handed on", response.Code, len(handed))
	}
	if h := handed[0].header; h.Get("X-Gateway-Subject") == "forged" || h.Get("X-Gateway-Extra") != "" || h.Get("X-Request-Id") != response.Header().Get("X-Request-Id") {
		t.Errorf("the upstream would receive %v", h)
	}
	if auditRecord(e, response.Header().Get("X-Request-Id"), "request.forwarded") == nil {
		t.Error("the admitted request has no outcome")
	}
	log, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	for _, claimed := range []string{"client-value", "forged"} {
		if strings.Contains(string(log), claimed) {
			t.Errorf("the audit log holds the client's %q", claimed)
		}
	}
	e.AssertReceipts(0, 0, 0)
}

func TestFetchSeparateNetworkAddressRespectsOffset(t *testing.T) {
	// Serial: sets EAT_PORT_OFFSET for the whole process.
	t.Setenv("EAT_PORT_OFFSET", "1000")
	if got := gatewaytest.WSLDataAddress(t, "192.0.2.1"); got != "192.0.2.1:19443" {
		t.Fatalf("separate-network listener: %s", got)
	}
}
