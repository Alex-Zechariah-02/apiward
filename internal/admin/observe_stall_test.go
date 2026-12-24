// A live-traffic viewer that stalls learns how many events it missed.

package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
)

// stallWriter hands each frame of a stream to the test in two steps: the
// write announces itself, then blocks, as on a full socket, until the test
// reads the frame.
type stallWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	frames  chan string
	gone    <-chan struct{}
}

func (w *stallWriter) SetWriteDeadline(time.Time) error { return nil }

func (w *stallWriter) Write(data []byte) (int, error) {
	select {
	case w.writing <- struct{}{}:
	case <-w.gone:
		return 0, http.ErrAbortHandler
	}
	select {
	case w.frames <- string(data):
		return len(data), nil
	case <-w.gone:
		return 0, http.ErrAbortHandler
	}
}

func TestEventStreamCountsMissedEvents(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	token, sess, err := s.sessions.Create(t.Context(), "ops", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	req := httptest.NewRequest(http.MethodGet, "/admin/events/stream", nil).WithContext(ctx)
	req.Header.Set("Accept", "text/event-stream")
	w := &stallWriter{httptest.NewRecorder(), make(chan struct{}), make(chan string), ctx.Done()}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		s.handleEventStream(w, req, caller{session: sess, token: token})
	}()
	t.Cleanup(func() {
		cancel()
		<-ended
	})
	// 10 s only stops a stream that never writes.
	await := func() {
		t.Helper()
		select {
		case <-w.writing:
		case <-time.After(10 * time.Second):
			t.Fatal("the stream wrote no frame")
		}
	}
	record := func(count int) {
		for range count {
			s.observations.Record(audit.Event{Kind: audit.RequestAdmitted, RequestID: "missed", Method: http.MethodGet, Path: "/a/x", Decision: "admit"})
		}
	}
	await()
	if frame := <-w.frames; frame != ": connected\n\n" {
		t.Fatalf("first frame %q", frame)
	}
	// The stream is blocked in the write of the first event with its queue
	// empty, so exactly the events past the queue's size are missed.
	const missed = 3
	record(1)
	await()
	record(monitor.QueueSize + missed)
	if frame := <-w.frames; !strings.HasPrefix(frame, "event: request\n") {
		t.Fatalf("frame before the loss %q", frame)
	}
	await()
	if frame := <-w.frames; !strings.HasPrefix(frame, fmt.Sprintf("event: dropped\ndata: {\"count\":%d}\n\nevent: request\n", missed)) {
		t.Fatalf("frame after the loss %q, want it to begin with the count %d", frame, missed)
	}
	metrics := httptest.NewRecorder()
	monitor.Metrics(s.observations, func() []monitor.Gauge { return nil }).ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if want := fmt.Sprintf("gateway_event_stream_dropped_total %d\n", missed); !strings.Contains(metrics.Body.String(), want) {
		t.Errorf("the metrics lack %q", want)
	}
}
