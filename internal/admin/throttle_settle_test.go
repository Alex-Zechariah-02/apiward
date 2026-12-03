// A sign-in attempt settles once: a second outcome, or a panic after the
// attempt began, leaves no attempt counted as still in progress.

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestAttemptSettlesOnce(t *testing.T) {
	now := time.Now()
	r := httptest.NewRequest(http.MethodPost, "/admin/session", nil)
	r.RemoteAddr = "127.0.0.1:40000"
	th := newThrottle()
	try, reason := th.begin("alice", r, now)
	if reason != admitted {
		t.Fatalf("attempt refused: %s", reason)
	}
	try.failed(now)
	try.abandoned()
	c := th.names["alice"]
	if c == nil {
		t.Fatal("the attempt's name has no counter")
	}
	if c.pending != 0 {
		t.Fatalf("pending = %d, want 0", c.pending)
	}
	if c.failures != 1 {
		t.Fatalf("failures = %d, want 1", c.failures)
	}
}

// panickingReads panics where sign-in reads the administrator.
type panickingReads struct{ store.Reads }

func (panickingReads) Administrator(context.Context, string) (store.Administrator, bool, error) {
	panic("test: store read failed")
}

func TestPanicAfterBeginFreesAttempt(t *testing.T) {
	t.Parallel()
	s := testServer(openController(t))
	s.store = panickingReads{s.store}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("sign-in did not reach the panicking read")
			}
		}()
		post(s.handleLogin, "/admin/session", `{"name":"alice","password":"a long and unusual test password"}`)
	}()
	s.throttle.mu.Lock()
	defer s.throttle.mu.Unlock()
	if c := s.throttle.names[nameKey("alice")]; c != nil && c.pending != 0 {
		t.Fatalf("pending = %d after the request ended; want 0", c.pending)
	}
}
