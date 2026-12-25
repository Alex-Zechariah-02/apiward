// Sign-in and enrolment: the sign-in record, failures of the gateway's own
// parts, enrolment throttling and the password rule.

package admin

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

const testOrigin = "http://127.0.0.1:1"

// withPassword opens a controller whose administrator alice has password.
func withPassword(t *testing.T, password string) *controller.Controller {
	t.Helper()
	return openSeeded(t, storetest.Options{Administrator: "alice"}, func(database string) {
		db, err := sql.Open("sqlite", store.DatabaseURI(database))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("UPDATE administrator SET password = ? WHERE name = 'alice'", hashPassword(password)); err != nil {
			t.Fatal(err)
		}
	})
}

// post sends body to handler as a same-origin JSON request.
func post(handler http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Origin", testOrigin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler(w, r)
	return w
}

// failures reads gateway_admin_failures_total for reason from the metrics.
func failures(t *testing.T, c *controller.Controller, reason string) string {
	t.Helper()
	w := httptest.NewRecorder()
	monitor.Metrics(c.Observations(), func() []monitor.Gauge { return nil }).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	prefix := "gateway_admin_failures_total{reason=\"" + reason + "\"} "
	for lines := bufio.NewScanner(w.Body); lines.Scan(); {
		if value, found := strings.CutPrefix(lines.Text(), prefix); found {
			return value
		}
	}
	t.Fatalf("no %s line in the metrics", prefix)
	return ""
}

// signInRecord is the one admin.authenticated record in c's security log.
func signInRecord(t *testing.T, c *controller.Controller) audit.Event {
	t.Helper()
	data, err := os.ReadFile(c.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	var found []audit.Event
	for line := range strings.Lines(string(audit.Content(data))) {
		var e audit.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("record %q: %v", line, err)
		}
		if e.Kind == "admin.authenticated" {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d sign-in records, want 1", len(found))
	}
	return found[0]
}

func TestSignIn(t *testing.T) {
	const password = "a long and unusual test password"
	login := `{"name":"alice","password":"` + password + `"}`

	// The client gets its session only after the sign-in record is durable.
	t.Run("record before session", func(t *testing.T) {
		c := withPassword(t, password)
		s := testServer(c)
		if w := post(s.handleLogin, "/admin/session", login); w.Code != http.StatusCreated || len(w.Result().Cookies()) != 1 {
			t.Fatalf("sign-in: %d %s", w.Code, w.Body)
		}
		if e := signInRecord(t, c); e.Actor != "alice" || e.Method != http.MethodPost || e.Path != "/admin/session" || e.Session == "" {
			t.Fatalf("sign-in record: %+v", e)
		}
		c.Audit().Fail(errors.New("test: the security log failed"))
		w := post(s.handleLogin, "/admin/session", login)
		if w.Code != http.StatusServiceUnavailable || len(w.Result().Cookies()) != 0 || c.Sessions().Count(time.Now()) != 1 {
			t.Fatalf("sign-in with a failed log: %d %v, %d sessions", w.Code, w.Result().Cookies(), c.Sessions().Count(time.Now()))
		}
		if got := failures(t, c, "audit"); got != "1" {
			t.Fatalf("audit failures counted: %s", got)
		}
	})

	// Signing in while holding a valid session cookie issues a fresh session
	// and revokes the superseded one; a failed sign-in leaves it active.
	t.Run("re-authentication revokes prior cookie", func(t *testing.T) {
		c := withPassword(t, password)
		s := testServer(c)
		first := post(s.handleLogin, "/admin/session", login)
		if first.Code != http.StatusCreated || len(first.Result().Cookies()) != 1 {
			t.Fatalf("first sign-in: %d %s", first.Code, first.Body)
		}
		prior := first.Result().Cookies()[0].Value
		postWithCookie := func(body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "/admin/session", strings.NewReader(body))
			r.Header.Set("Origin", testOrigin)
			r.Header.Set("Content-Type", "application/json")
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: prior})
			w := httptest.NewRecorder()
			s.handleLogin(w, r)
			return w
		}
		if w := postWithCookie(`{"name":"alice","password":"not the password at all"}`); w.Code != http.StatusUnauthorized {
			t.Fatalf("failed re-authentication: %d %s", w.Code, w.Body)
		}
		if !c.Sessions().Active(prior, time.Now()) {
			t.Fatal("failed re-authentication revoked the active session")
		}
		second := postWithCookie(login)
		if second.Code != http.StatusCreated || len(second.Result().Cookies()) != 1 {
			t.Fatalf("re-authentication: %d %s", second.Code, second.Body)
		}
		fresh := second.Result().Cookies()[0].Value
		if fresh == prior || !c.Sessions().Active(fresh, time.Now()) {
			t.Fatal("re-authentication did not issue a fresh active session")
		}
		if c.Sessions().Active(prior, time.Now()) {
			t.Fatal("re-authentication left the prior session cookie active")
		}
	})

	// Only the right password of an active administrator signs in: a wrong
	// one, or the right one of a quarantined administrator, is refused.
	t.Run("wrong password or quarantined name", func(t *testing.T) {
		c := withPassword(t, password)
		s := testServer(c)
		if w := post(s.handleLogin, "/admin/session", `{"name":"alice","password":"not the password at all"}`); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Fatalf("wrong password: %d %s", w.Code, w.Body)
		}
		quarantined := openSeeded(t, storetest.Options{Administrator: "alice"}, func(database string) {
			db, err := sql.Open("sqlite", store.DatabaseURI(database))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec("UPDATE administrator SET password = ?, status = 'quarantined' WHERE name = 'alice'", hashPassword(password)); err != nil {
				t.Fatal(err)
			}
		})
		if w := post(testServer(quarantined).handleLogin, "/admin/session", login); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Fatalf("quarantined administrator: %d %s", w.Code, w.Body)
		}
	})

	// A sign-in shed for lack of a hashing slot is answered busy and counted.
	t.Run("busy is counted", func(t *testing.T) {
		c := withPassword(t, password)
		s := testServer(c)
		// docs/keys.md: at most 2 passwords are checked at once.
		for range 2 {
			if !s.acquireHashing() {
				t.Fatal("fewer than 2 password checks at once")
			}
		}
		if w := post(s.handleLogin, "/admin/session", login); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "busy") {
			t.Fatalf("sign-in without a slot: %d %s", w.Code, w.Body)
		}
		if got := failures(t, c, "busy"); got != "1" {
			t.Fatalf("busy failures counted: %s", got)
		}
	})

	// Wrong enrolment secrets count against the name like wrong passwords.
	t.Run("enrolment failures lock the name", func(t *testing.T) {
		s := testServer(openController(t))
		enrol := `{"name":"bob","secret":"not-the-secret","password":"` + password + `"}`
		for range maxNameFailures {
			if w := post(s.handleEnrol, "/admin/enrol", enrol); w.Code != http.StatusUnauthorized {
				t.Fatalf("wrong secret: %d %s", w.Code, w.Body)
			}
		}
		if w := post(s.handleEnrol, "/admin/enrol", enrol); w.Code != http.StatusTooManyRequests {
			t.Fatalf("after %d wrong secrets: %d %s", maxNameFailures, w.Code, w.Body)
		}
	})

	// The password rule refuses a common password in any letter case.
	t.Run("common passwords", func(t *testing.T) {
		for candidate, want := range map[string]bool{
			"qwerty123456789": false,
			"QWERTY123456789": false,
			password:          true,
			"short":           false,
		} {
			if got := passwordProblem(candidate) == ""; got != want {
				t.Errorf("passwordProblem(%q) accepted = %v, want %v", candidate, got, want)
			}
		}
	})
	// The rule takes minPasswordRunes code points to maxPasswordBytes bytes of valid UTF-8.
	t.Run("length and encoding bounds", func(t *testing.T) {
		text := strings.Repeat("Vq7#Zx9!", maxPasswordBytes/8+1)
		for _, c := range []struct {
			candidate string
			want      bool
		}{
			{text[:minPasswordRunes-1], false},
			{text[:minPasswordRunes], true},
			{text[:maxPasswordBytes], true},
			{text[:maxPasswordBytes+1], false},
			{text[:minPasswordRunes] + "\xff", false},
		} {
			if got := passwordProblem(c.candidate) == ""; got != c.want {
				t.Errorf("passwordProblem of %d bytes accepted = %v, want %v", len(c.candidate), got, c.want)
			}
		}
	})
}

func TestPasswordProblemNamesTheFirstFailingCheck(t *testing.T) {
	t.Parallel()
	common := ""
	for _, candidate := range commonPasswords() {
		if utf8.RuneCountInString(candidate) >= minPasswordRunes {
			common = candidate
			break
		}
	}
	if common == "" {
		t.Fatalf("no common password has at least %d code points", minPasswordRunes)
	}
	for candidate, want := range map[string]string{
		"abcdefghijklmn":                        "too_short",
		strings.Repeat("a", maxPasswordBytes+1): "too_long",
		"abcdefghijklmn\xff":                    "not_text",
		common:                                  "too_common",
		"mzvqkxbwfjhdglptrsnc":                  "",
	} {
		if got := passwordProblem(candidate); got != want {
			t.Errorf("passwordProblem of %d bytes = %q, want %q", len(candidate), got, want)
		}
	}
}
