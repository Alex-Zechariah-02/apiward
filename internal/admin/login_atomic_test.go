// Sign-in keeps existing sessions on audit failure and refuses a credential
// replaced after the password snapshot was read.

package admin

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestFailedSignInKeepsSessionsAtCapacity(t *testing.T) {
	t.Parallel()
	const password = "a long and unusual test password"
	c := withPassword(t, password)
	s := testServer(c)
	now := time.Now()
	var tokens []string
	for i := range session.DefaultPerAdmin {
		token, _, err := s.sessions.Create(t.Context(), "alice", 1, now.Add(time.Duration(i)*time.Millisecond), acceptSession)
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, token)
	}
	c.Audit().Fail(errors.New("test: audit unavailable"))
	w := post(s.handleLogin, "/admin/session", `{"name":"alice","password":"`+password+`"}`)
	if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 {
		t.Fatalf("failed sign-in: status %d, cookies %d", w.Code, len(w.Result().Cookies()))
	}
	for i, token := range tokens {
		if _, reason := s.sessions.Lookup(token, time.Now()); reason != "" {
			t.Errorf("existing session %d ended on failed sign-in: %s", i, reason)
		}
	}
}

func acceptSession(context.Context, session.Session) error { return nil }

type credentialReads struct {
	store.Reads
	change func()
	once   sync.Once
}

func (r *credentialReads) Administrator(ctx context.Context, name string) (store.Administrator, bool, error) {
	admin, found, err := r.Reads.Administrator(ctx, name)
	r.once.Do(r.change)
	return admin, found, err
}

func TestSignInRefusesPasswordChangedAfterSnapshot(t *testing.T) {
	t.Parallel()
	const password = "a long and unusual test password"
	c := withPassword(t, password)
	s := testServer(c)
	reads := c.Reads()
	if reads == nil {
		t.Fatal("controller has no open store")
	}
	admin, found, err := reads.Administrator(t.Context(), "alice")
	if err != nil || !found {
		t.Fatalf("administrator setup: found %v, error %v", found, err)
	}
	replacement := hashPassword("a different long and unusual test password")
	s.store = &credentialReads{Reads: s.store, change: func() {
		_, status := c.ChangePassword(t.Context(), admin, replacement)
		if status != http.StatusOK {
			t.Fatalf("password change: status %d", status)
		}
	}}
	w := post(s.handleLogin, "/admin/session", `{"name":"alice","password":"`+password+`"}`)
	if w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
		t.Errorf("stale sign-in: status %d, cookies %d", w.Code, len(w.Result().Cookies()))
	}
	if got := s.sessions.Count(time.Now()); got != 0 {
		t.Errorf("stale credential created %d sessions", got)
	}
	data, err := os.ReadFile(c.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(`"kind":"admin.authenticated"`)) {
		t.Error("stale credential recorded a successful sign-in")
	}
}
