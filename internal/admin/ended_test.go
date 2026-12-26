// The security log's record of each session that the gateway ends: its cause,
// its administrator and its reference, and never a secret.

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// logged closes c's security log and returns its text and its records of kind.
func logged(t *testing.T, c *controller.Controller, kind string) (string, []audit.Event) {
	t.Helper()
	if err := c.Audit().Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	data, err := audit.ReadContent(c.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	var found []audit.Event
	for line := range strings.Lines(string(data)) {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("record %q: %v", line, err)
		}
		if e.Kind == kind {
			found = append(found, e)
		}
	}
	return string(data), found
}

func TestEndedSessionsAreRecorded(t *testing.T) {
	t.Parallel()
	const password = "a long and unusual test password"
	c := withPassword(t, password)
	s := testServer(c)
	api := s.Handler()
	var secrets, want []string
	// send makes a request of the session of token, "" for none.
	send := func(status int, method, path, token, csrf, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), method, testOrigin+path, strings.NewReader(body))
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(csrfHeader, csrf)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body, status)
		}
		return w
	}
	signIn := func(prior, password string) (string, session.Session) {
		t.Helper()
		token := send(http.StatusCreated, http.MethodPost, "/admin/session", prior, "", `{"name":"alice","password":"`+password+`"}`).Result().Cookies()[0].Value
		held, reason := c.Sessions().Lookup(token, time.Now())
		if reason != "" {
			t.Fatalf("the new session: %s", reason)
		}
		secrets = append(secrets, token, held.CSRF)
		return token, held
	}
	ends := func(held session.Session, reason string) {
		want = append(want, held.Reference+" alice "+reason)
	}

	first, held := signIn("", password)
	send(http.StatusUnauthorized, http.MethodPost, "/admin/session", first, "", `{"name":"alice","password":"not the password at all"}`)
	ends(held, "replaced")
	second, held := signIn(first, password)
	send(http.StatusNoContent, http.MethodDelete, "/admin/session", second, held.CSRF, "")

	oldest, held := signIn("", password)
	ends(held, "session_limit")
	for range session.DefaultPerAdmin - 1 {
		signIn("", password)
	}
	token, held := signIn("", password)
	if c.Sessions().Active(oldest, time.Now()) {
		t.Fatal("the oldest session outlived the limit")
	}
	// The password change ends the session that asks for it, too.
	for _, secret := range secrets {
		if other, reason := c.Sessions().Lookup(secret, time.Now()); reason == "" {
			ends(other, "credential_changed")
		}
	}
	const changed = "a second long and unusual test password"
	send(http.StatusNoContent, http.MethodPut, "/admin/password", token, held.CSRF, `{"current_password":"`+password+`","new_password":"`+changed+`"}`)

	// The next request finds the lost access.
	token, held = signIn("", changed)
	s.store = quarantined{s.store}
	ends(held, "credential_changed")
	send(http.StatusUnauthorized, http.MethodGet, "/admin/session", token, "", "")

	text, records := logged(t, c, "admin.session_ended")
	var got []string
	for _, e := range records {
		got = append(got, e.Session+" "+e.Actor+" "+e.Reason)
	}
	slices.Sort(got)
	slices.Sort(want)
	// One replaced, one at the limit, all of one administrator, one without access.
	if len(want) != session.DefaultPerAdmin+3 || !slices.Equal(got, want) {
		t.Errorf("recorded %q\nwant %q", got, want)
	}
	for i, secret := range secrets {
		if strings.Contains(text, secret) {
			t.Errorf("the log holds secret %d of a session", i)
		}
	}
}

// quarantined reads each administrator as one who lost access.
type quarantined struct{ store.Reads }

func (q quarantined) Administrator(ctx context.Context, name string) (store.Administrator, bool, error) {
	admin, found, err := q.Reads.Administrator(ctx, name)
	admin.Status = "quarantined"
	return admin, found, err
}

// A session ends also when the log cannot take its record, which is counted.
func TestSessionEndsWithoutLog(t *testing.T) {
	t.Parallel()
	c := openController(t)
	if _, _, err := c.Sessions().Create(t.Context(), "alice", 1, time.Now(), acceptSession); err != nil {
		t.Fatal(err)
	}
	c.Audit().Fail(errors.New("test: the security log failed"))
	before := c.Audit().Lost()
	c.Sessions().RevokeAdmin("alice", time.Now())
	if live, lost := c.Sessions().Count(time.Now()), c.Audit().Lost()-before; live != 0 || lost != 1 {
		t.Fatalf("%d sessions live and %d records counted as lost, want 0 and 1", live, lost)
	}
}

// A sign-out whose session a new password ended first has no record of its own.
func TestSignOutAfterSessionEnded(t *testing.T) {
	t.Parallel()
	c := openSeeded(t, storetest.Options{Administrator: "alice"}, nil)
	s := testServer(c)
	token, held, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	s.store = &credentialReads{Reads: s.store, change: func() { s.sessions.RevokeAdmin("alice", time.Now()) }}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, testOrigin+"/admin/session", nil)
	r.Header.Set("Origin", testOrigin)
	r.Header.Set(csrfHeader, held.CSRF)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("sign-out: %d %s", w.Code, w.Body)
	}
	text, ended := logged(t, c, "admin.session_ended")
	if len(ended) != 1 || strings.Contains(text, `"kind":"admin.logout"`) {
		t.Errorf("want one admin.session_ended and no admin.logout in:\n%s", text)
	}
}
