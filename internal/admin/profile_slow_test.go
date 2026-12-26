// Profiles whose client reads slowly: what is left to send ends with the
// session, with the gateway and after the time of any other answer.

package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime/trace"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
)

// slowPace is how long a slow client takes for each write: less than
// streamWriteWait, so no write fails on its own.
const slowPace = streamWriteWait - time.Second

// slowWriter is a client that reads slowly. A write fails only once the
// connection's deadline is moved to the present.
type slowWriter struct {
	header http.Header
	once   sync.Once
	past   chan struct{}
}

func newSlowWriter() *slowWriter {
	return &slowWriter{header: http.Header{}, past: make(chan struct{})}
}

func (s *slowWriter) Header() http.Header { return s.header }
func (s *slowWriter) WriteHeader(int)     {}

func (s *slowWriter) SetWriteDeadline(limit time.Time) error {
	if time.Until(limit) <= 0 {
		s.once.Do(func() { close(s.past) })
	}
	return nil
}

func (s *slowWriter) FlushError() error {
	select {
	case <-time.After(slowPace):
		return nil
	case <-s.past:
		return os.ErrDeadlineExceeded
	}
}

func (s *slowWriter) Write(data []byte) (int, error) {
	if err := s.FlushError(); err != nil {
		return 0, err
	}
	return len(data), nil
}

// abortion runs serve and returns what it panicked with.
func abortion(serve func()) (cause any) {
	defer func() { cause = recover() }()
	serve()
	return nil
}

func checkAborted(t *testing.T, cause any) {
	t.Helper()
	if err, ok := cause.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
		t.Errorf("the profile ended with %v, want http.ErrAbortHandler", cause)
	}
}

func TestSlowTransferEnds(t *testing.T) {
	t.Parallel()
	key := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(key, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	const (
		idle = 10 * time.Second
		full = controller.AdminWriteTimeout
	)
	stop := func(s *Server, _ string) { s.control.BeginStop() }
	endless := func(d *download) {
		for {
			if _, err := d.Write([]byte("part")); err != nil {
				return
			}
		}
	}
	for _, tt := range []struct {
		name       string
		idle       time.Duration
		write      func(*download)
		end        func(*Server, string)
		at, within time.Duration // when end runs, and when the transfer is over
	}{
		{"no end", time.Hour, endless, nil, 0, full},
		{"stop", time.Hour, endless, stop, 5 * time.Second, 5*time.Second + stopTransfer},
		{"stop near the limit", time.Hour, endless, stop, full - time.Second, full},
		{"stop during the last bytes", time.Hour, func(*download) {}, stop, 0, stopTransfer},
		{"signed out", time.Hour, endless, func(s *Server, token string) { s.sessions.SignOut(token) }, 5 * time.Second, 5 * time.Second},
		{"idle", idle, endless, nil, 0, idle + sessionCheck},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				c, err := controller.Prepare(controller.Config{
					Database: "gateway.db", AuditLog: "audit.log", AdminListen: "127.0.0.1:1",
					JWT: pipeline.TrustConfig{Issuer: issuertest.Name, Audience: issuertest.Audience,
						Keys: []pipeline.VerificationKey{{Kid: issuertest.KeyID, PublicKeyFile: key}}},
				}, slog.New(slog.DiscardHandler))
				if err != nil {
					t.Fatal(err)
				}
				s := testServer(c)
				s.sessions = session.New(tt.idle, 2*time.Hour, 1, func(session.Ended) {})
				token, created, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
				if err != nil {
					t.Fatal(err)
				}
				if tt.end != nil {
					time.AfterFunc(tt.at, func() { tt.end(s, token) })
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				d := &download{w: newSlowWriter(), ctx: ctx, cancel: cancel}
				begun := time.Now()
				checkAborted(t, abortion(func() {
					s.send(d, caller{session: created, token: token}, func() { tt.write(d) })
				}))
				if took := time.Since(begun); took > tt.within {
					t.Errorf("the transfer took %v, want at most %v", took, tt.within)
				}
			})
		})
	}
}

// Serial: Go records one trace at a time for the whole process.
func TestSlowClientEndsTrace(t *testing.T) {
	for name, end := range map[string]func(*Server, string){
		"stop":       func(s *Server, _ string) { s.control.BeginStop() },
		"signed out": func(s *Server, token string) { s.sessions.SignOut(token) },
	} {
		s := testServer(openController(t))
		token, created, err := s.sessions.Create(t.Context(), "ops", 1, time.Now(), acceptSession)
		if err != nil {
			t.Fatal(err)
		}
		aborted := make(chan any, 1)
		go func() {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin/profiles/trace?seconds=1", nil)
			r.SetPathValue("name", "trace")
			aborted <- abortion(func() { s.handleProfile(newSlowWriter(), r, caller{session: created, token: token}) })
		}()
		gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the recording to begin", trace.IsEnabled)
		// Past the second of the recording, so what is left is the transfer.
		<-time.After(2 * time.Second)
		end(s, token)
		select {
		case cause := <-aborted:
			checkAborted(t, cause)
		case <-time.After(controller.ShutdownWait):
			t.Errorf("%s: a slow client held the trace", name)
			<-aborted
		}
	}
}
