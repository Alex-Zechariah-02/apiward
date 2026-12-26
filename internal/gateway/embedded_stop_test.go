// A host whose wait for Stop ends first can call it again and learn how the
// stop really ended.

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestStopContinuesPastCallerWait(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	lib := openEmbedded(e)
	if err := lib.Start(); err != nil {
		t.Fatal(err)
	}
	held, free := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(free) })
	defer release()
	e.A.Handle = func(http.ResponseWriter, *http.Request) bool {
		close(held)
		<-free
		return false
	}
	answer := httptest.NewRecorder()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		lib.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	}()
	select {
	case <-held:
	case <-answered:
		t.Fatalf("the request ended before it reached the upstream: %d", answer.Code)
	}

	expired, cancel := context.WithCancel(t.Context())
	cancel()
	for range 2 {
		if err := lib.Stop(expired); !errors.Is(err, ErrIncomplete) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Stop whose wait ended: %v", err)
		}
	}
	refused := httptest.NewRecorder()
	lib.ServeHTTP(refused, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	if refused.Code != http.StatusServiceUnavailable {
		t.Fatalf("a request after Stop returned: %d", refused.Code)
	}

	// The stop has given up on the first caller's wait and still waits for the request.
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the calls to close", func() bool {
		return callsState(lib.calls.state.Load()) == callsClosed
	})
	select {
	case <-lib.stopped:
		t.Fatalf("the stop ended with a request in progress: %v", lib.stopErr)
	case <-time.After(300 * time.Millisecond):
	}
	release()
	<-answered
	if err := lib.Stop(t.Context()); err != nil {
		t.Fatalf("Stop after the request ended: %v", err)
	}
	if err := lib.Stop(expired); err != nil {
		t.Fatalf("Stop once the gateway has stopped: %v", err)
	}
	if ev := auditRecord(e, answer.Header().Get("X-Request-Id"), "request.forwarded"); ev == nil || ev["status"] != float64(http.StatusOK) {
		t.Fatalf("the request in progress is recorded as %v", ev)
	}
	gatewaytest.AssertDeploymentFree(t, e.Database)
}

// A refusal after the stop has the shape of every other refusal.
func TestStoppedRefusalHasReference(t *testing.T) {
	t.Parallel()
	lib := openEmbedded(gatewaytest.NewEnv(t))
	if err := lib.Stop(t.Context()); err != nil {
		t.Fatal(err)
	}
	refused := httptest.NewRecorder()
	lib.ServeHTTP(refused, httptest.NewRequest(http.MethodGet, "/a/x", nil))
	var body struct {
		Error     string `json:"error"`
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal(refused.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if refused.Code != http.StatusServiceUnavailable || body.Error != "gateway_unavailable" || body.RequestID == "" ||
		refused.Header().Get("X-Request-Id") != body.RequestID || refused.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("refusal after the stop: %d %+v %v", refused.Code, body, refused.Header())
	}
}
