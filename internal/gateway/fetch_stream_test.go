// Fetch live event stream: a stalled viewer cannot block enforcement.

package gateway

import (
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// The viewer's queue is full and nothing reads it, as behind a client whose
// socket buffers filled: a request is still admitted and forwarded, and the
// viewer loses its event. The stream's drop notice is an admin test.
func TestFetchStalledViewerCannotBlockEnforcement(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	controller, _ := serveNative(e, e.Policy(e.A, true), forwardTimeouts)
	observed := controller.Observations()
	viewer := observed.Subscribe()
	if viewer == nil {
		t.Fatal("no place for a viewer")
	}
	t.Cleanup(func() { observed.Unsubscribe(viewer) })
	for range monitor.QueueSize {
		observed.Record(audit.Event{RequestID: "backlog", Time: time.Now().UTC(), Method: http.MethodGet, Path: "/a/x", API: "a", Operation: "read-a", Decision: "forwarded", Stage: "FORWARD", Status: http.StatusOK})
	}
	if dropped := observed.TakeDropped(viewer); dropped != 0 {
		t.Fatalf("%d events dropped before the queue was full", dropped)
	}
	if code, body := e.Get("/a/actual-probe"); code != http.StatusOK {
		t.Fatalf("stalled viewer affected admission: %d %s", code, body)
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the probe's event to be dropped", func() bool { return observed.TakeDropped(viewer) > 0 })
	e.AssertReceipts(1, 0, 0)
}
