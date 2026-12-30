// The record of a profile fetch: saved before the profile starts, so no
// profile leaves the gateway without it.

package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestProfileNeedsItsRecord(t *testing.T) {
	t.Parallel()
	for name, spoil := range map[string]func(*Server){
		"failed log": func(s *Server) { s.audit.Fail(errors.New("test: the security log failed")) },
		// A log whose queue has no room at all.
		"full queue": func(s *Server) { s.audit = &audit.AuditLog{} },
	} {
		for _, path := range []string{"heap", "cpu?seconds=1"} {
			t.Run(name+" "+path, func(t *testing.T) {
				t.Parallel()
				p := serveProfiles(t, store.PermAll, spoil)
				if code, body := p.refused(path); code != http.StatusServiceUnavailable || strings.TrimSpace(body) != `{"error":"unavailable"}` {
					t.Fatalf("answer %d %+.200q, want 503 unavailable alone", code, body)
				}
				if got := failures(t, p.control, "audit"); got != "1" {
					t.Errorf("audit failures counted: %s", got)
				}
			})
		}
	}
}

// A log that does not answer holds a fetch for the audit wait, and never so
// long that the refusal could not be sent within the listener's write limit.
func TestProfileRecordWaitEnds(t *testing.T) {
	t.Parallel()
	key := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(key, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	for wait, want := range map[time.Duration]time.Duration{
		controller.DefaultAuditWait: controller.DefaultAuditWait,
		controller.MaxAuditWait:     controller.AdminWriteTimeout - answerRoom,
	} {
		t.Run(wait.String(), func(t *testing.T) {
			t.Parallel()
			folder := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				c, err := controller.Prepare(controller.Config{
					Database: "gateway.db", AuditLog: "audit.log", AdminListen: "127.0.0.1:1", AuditTimeout: wait,
					JWT: pipeline.TrustConfig{Issuer: issuertest.Name, Audience: issuertest.Audience,
						Keys: []pipeline.VerificationKey{{Kid: issuertest.KeyID, PublicKeyFile: key}}},
				}, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatal(err)
				}
				// The log's writer stops in its first signature until resume closes.
				signing, resume := make(chan struct{}, 1), make(chan struct{})
				log := audit.OpenAudit(filepath.Join(folder, "audit.log"), audit.Settings{
					MaxBytes: audit.DefaultAuditBytes, MaxFiles: audit.DefaultAuditFiles,
					Signer: func([]byte) (string, []byte, error) {
						select {
						case signing <- struct{}{}:
						default:
						}
						<-resume
						return "", nil, errors.New("test: no signature")
					},
				})
				<-signing
				s := testServer(c)
				s.config.Profiling = true
				s.audit = log
				s.store = &leavingReads{leave: func() {}}
				token, _, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testOrigin+"/admin/profiles/heap", nil)
				r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
				w := httptest.NewRecorder()
				start := time.Now()
				s.Handler().ServeHTTP(w, r)
				if took := time.Since(start); took != want {
					t.Errorf("the fetch was held for %s, want %s", took, want)
				}
				if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"unavailable"}` {
					t.Errorf("answer %d %+.200q, want 503 unavailable alone", w.Code, w.Body)
				}
				close(resume)
				if err := log.Close(t.Context()); !errors.Is(err, audit.ErrIncomplete) {
					t.Errorf("close without the last signature: %v", err)
				}
			})
		})
	}
}

// Each attempt has one record, also one that the handler then refuses.
func TestProfileAttemptIsRecordedOnce(t *testing.T) {
	t.Parallel()
	p := serveProfiles(t, store.PermAll, nil)
	p.api.recordings <- struct{}{} // another recording runs
	for path, want := range map[string]int{
		"heap": http.StatusOK, "mutex?seconds=1": http.StatusBadRequest, "trace?seconds=0": http.StatusBadRequest,
		"cpu?seconds=1": http.StatusConflict, "cmdline": http.StatusNotFound,
	} {
		if r := p.get(t.Context(), path); r.err != nil || r.code != want {
			t.Fatalf("%s: %d %v, want %d", path, r.code, r.err, want)
		}
	}
	_, reads := logged(t, p.control, "admin.read")
	count := map[string]int{}
	for _, e := range reads {
		if e.Actor != "alice" || e.Session == "" {
			t.Errorf("record %+v, want alice and her session", e)
		}
		count[strings.TrimPrefix(e.Path, "/admin/profiles/")]++
	}
	for _, name := range []string{"heap", "mutex", "trace", "cpu", "cmdline"} {
		if count[name] != 1 {
			t.Errorf("%d records of %s, want 1", count[name], name)
		}
	}
}

func TestProfileRefusalHasNoRead(t *testing.T) {
	t.Parallel()
	p := serveProfiles(t, store.PermRead, nil)
	if code, body := p.refused("heap"); code != http.StatusForbidden {
		t.Fatalf("without every permission: %d %s", code, body)
	}
	if _, reads := logged(t, p.control, "admin.read"); len(reads) != 0 {
		t.Errorf("a refused fetch is recorded as a read: %+v", reads)
	}
}

// A page of another site, also one on another port of this host, makes the browser of an
// administrator send a read with the session cookie. Its profile never starts.
func TestReadForAnotherSiteIsRefused(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	s.config.Profiling = true
	token, _, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	s.store = &leavingReads{Reads: s.store, leave: func() {}} // alice, with every permission
	refused := 0
	// Browsers send nothing over plain HTTP to another host; tools never do.
	for site, want := range map[string]int{
		"": http.StatusOK, "same-origin": http.StatusOK, "none": http.StatusOK,
		"same-site": http.StatusForbidden, "cross-site": http.StatusForbidden, "other": http.StatusForbidden,
	} {
		paths := []string{"/admin/status"}
		if want == http.StatusForbidden {
			paths = append(paths, "/admin/profiles/heap") // which a recorder cannot take
			refused += len(paths)
		}
		for _, path := range paths {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testOrigin+path, nil)
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
			if site != "" {
				r.Header.Set("Sec-Fetch-Site", site)
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("%s from site %q: %d, want %d", path, site, w.Code, want)
			}
		}
	}
	_, records := logged(t, c, audit.AdminDenied)
	if len(records) != refused {
		t.Errorf("%d refusals recorded, want %d", len(records), refused)
	}
	for _, e := range records {
		if e.Reason != "bad_origin" || e.Actor != "alice" {
			t.Errorf("refusal recorded as %+v", e)
		}
	}
}

// A client that leaves while its record is saved is no failure of the log.
func TestProfileClientLeavesBeforeRecord(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	s.config.Profiling = true
	token, _, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	s.store = &leavingReads{Reads: s.store, leave: leave}
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, testOrigin+"/admin/profiles/heap", nil)
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	func() {
		defer func() {
			if cause := recover(); cause != http.ErrAbortHandler {
				t.Errorf("the abandoned profile ended with %v, want http.ErrAbortHandler", cause)
			}
		}()
		s.Handler().ServeHTTP(w, r)
	}()
	if w.Body.Len() != 0 {
		t.Errorf("the client that left was sent %d bytes", w.Body.Len())
	}
	if got := failures(t, c, "audit"); got != "0" {
		t.Errorf("audit failures counted: %s", got)
	}
	if _, reads := logged(t, c, "admin.read"); len(reads) != 1 {
		t.Errorf("%d records of the fetch, want 1", len(reads))
	}
}

// leavingReads finds alice with every permission, and then her client is gone.
type leavingReads struct {
	store.Reads
	leave context.CancelFunc
}

func (r *leavingReads) Administrator(context.Context, string) (store.Administrator, bool, error) {
	r.leave()
	return store.Administrator{Name: "alice", Status: store.AdminActive, Credential: 1, Permissions: store.PermAll}, true, nil
}
