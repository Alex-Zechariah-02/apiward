// Admin API records: read-only POST requests, database failures and the
// lifetime of state-changing requests.

package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A POST that only asks a question is recorded as a read, and a request the
// database cannot serve is recorded and counted.
func TestAdminRecords(t *testing.T) {
	c := openSeeded(t, storetest.Options{Administrator: "alice"}, nil)
	s := testServer(c)
	handler := s.Handler()
	token, created, err := c.Sessions().Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	send := func(ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:1"
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("X-CSRF-Token", created.CSRF)
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	send(t.Context(), http.MethodPost, "/admin/access-check", `{}`)
	// An expired deadline makes the store read fail without touching the
	// database.
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if w := send(expired, http.MethodGet, "/admin/status", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status with a failed store read: %d %s", w.Code, w.Body)
	}
	if got := failures(t, c, "store"); got != "1" {
		t.Fatalf("store failures counted: %s", got)
	}
	// A client that left is not a gateway failure: nothing more is counted.
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	send(cancelled, http.MethodGet, "/admin/status", "")
	if got := failures(t, c, "store"); got != "1" {
		t.Fatalf("a request whose client left was counted as a store failure: %s", got)
	}
	// A signed-in read the database cannot serve names its administrator.
	who := caller{admin: store.Administrator{Name: "alice"}, session: created}
	s.handlePolicy(httptest.NewRecorder(), httptest.NewRequestWithContext(expired, http.MethodGet, "/admin/policy", nil), who)
	// So does a stale change whose answer needs a read that fails.
	s.writePolicyOutcome(httptest.NewRecorder(), httptest.NewRequestWithContext(expired, http.MethodPost, "/admin/policy/activate", nil), who, controller.Outcome{}, http.StatusPreconditionFailed, 0)
	want := []string{
		`"kind":"admin.read","method":"POST","path":"/admin/access-check"`,
		`"kind":"admin.rejected","status":503,"method":"GET","path":"/admin/status","reason":"store"`,
		`"kind":"admin.denied","status":503,"method":"GET","path":"/admin/policy","actor":"alice"`,
		`"kind":"admin.denied","status":503,"method":"POST","path":"/admin/policy/activate","actor":"alice"`,
	}
	if err := c.Audit().Close(t.Context()); err != nil {
		t.Fatalf("closing the audit log: %v", err)
	}
	data, err := os.ReadFile(c.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	missing := ""
	for _, part := range want {
		if !strings.Contains(string(data), part) {
			missing = part
		}
	}
	if missing != "" {
		t.Fatalf("no record with %s in:\n%s", missing, data)
	}
}

// A state-changing request outlives its client but not the admin listener's
// write limit.
func TestWritesDeadline(t *testing.T) {
	var live bool
	var deadline time.Time
	detached := detachWrites(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live = r.Context().Err() == nil
		deadline, _ = r.Context().Deadline()
	}))
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	recorder := httptest.NewRecorder()
	const budget = controller.AdminWriteTimeout - answerRoom
	earliest := time.Now().Add(budget)
	detached.ServeHTTP(recorder, httptest.NewRequestWithContext(gone, http.MethodPost, "/admin/candidates", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("detached write status: %d", recorder.Code)
	}
	latest := time.Now().Add(budget)
	if !live || deadline.Before(earliest) || deadline.After(latest) {
		t.Fatalf("detached write: live %v, deadline %v, want %v to %v", live, deadline, earliest, latest)
	}
}

// A key set whose write breaks off aborts the connection instead of ending
// like a complete answer.
func TestJWKSAbortsOnWriteFailure(t *testing.T) {
	defer func() {
		recovered := recover()
		err, ok := recovered.(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", recovered)
		}
	}()
	s := &Server{jwks: func() []byte { return []byte(`{"keys":[]}`) }}
	s.handleJWKS(&brokenWriter{header: http.Header{}}, httptest.NewRequest(http.MethodGet, "/jwks", nil))
}
