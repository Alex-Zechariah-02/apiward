// A data request is a producer of audit records from its first step to its last
// record.

package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// From the moment the registration is closed, a request gets the answer of a
// stopping gateway, reaches no upstream and leaves no record.
func TestRequestAfterTheRegistrationIsRefused(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	c, h, f := serveEnforcement(e, e.Policy(e.A, false), pipeline.Limits{})
	held, free := make(chan struct{}), make(chan struct{})
	f.setRespond(func(w http.ResponseWriter, _ *http.Request) error {
		close(held)
		<-free
		w.WriteHeader(http.StatusOK)
		return nil
	})
	first := make(chan string, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/a/x", nil))
		first <- w.Header().Get("X-Request-Id")
	}()
	<-held
	idle := c.Audit().Drain(time.Now().Add(time.Minute))
	late := httptest.NewRecorder()
	h.ServeHTTP(late, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if late.Code != http.StatusServiceUnavailable || !strings.Contains(late.Body.String(), "gateway_unavailable") || len(f.handed()) != 1 {
		t.Errorf("a late request: %d %s, %d at the upstream", late.Code, late.Body, len(f.handed()))
	}
	select {
	case <-idle:
		t.Error("the drain did not wait for the request in progress")
	default:
	}
	close(free)
	id := <-first
	<-idle
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	events := e.AuditEvents()
	if gatewaytest.FindEvent(events, audit.RequestForwarded, id) == nil {
		t.Error("the request in progress left no outcome")
	}
	if id := late.Header().Get("X-Request-Id"); id == "" || gatewaytest.FindEvent(events, audit.RequestRejected, id) != nil {
		t.Errorf("the refused request %q has a record", id)
	}
}
