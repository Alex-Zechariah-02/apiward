// An Admin API request is a producer of audit records from its first step to its
// last record.

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// waitingReads finds alice once free closes.
type waitingReads struct {
	store.Reads
	entered chan<- struct{}
	free    <-chan struct{}
}

func (r *waitingReads) Administrator(context.Context, string) (store.Administrator, bool, error) {
	close(r.entered)
	<-r.free
	return store.Administrator{Name: "alice", Status: store.AdminActive, Credential: 1, Permissions: store.PermAll}, true, nil
}

func TestDrainWaitsForAnAdminRequest(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	entered, free := make(chan struct{}), make(chan struct{})
	s.store = &waitingReads{Reads: s.store, entered: entered, free: free}
	token, _, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	ask := func() *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+s.config.AdminListen+"/admin/keys", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- ask() }()
	<-entered
	idle := c.Audit().Drain(time.Now().Add(time.Minute))
	late := ask()
	if body := strings.TrimSpace(late.Body.String()); late.Code != http.StatusServiceUnavailable || body != `{"error":"unavailable"}` ||
		late.Header().Get("X-Content-Type-Options") != "nosniff" || late.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("a request after the registration closed: %d %s %v", late.Code, body, late.Header())
	}
	select {
	case <-idle:
		t.Error("the drain did not wait for the request in progress")
	default:
	}
	close(free)
	if w := <-first; w.Code != http.StatusOK {
		t.Errorf("the request in progress: %d %s", w.Code, w.Body)
	}
	<-idle
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), `"path":"/admin/keys"`); n != 1 {
		t.Errorf("%d records of the two requests, want that of the first:\n%s", n, data)
	}
}
