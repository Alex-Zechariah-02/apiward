// Runtime profiles: who may read them, what each answer holds, and how a
// recording ends.

package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// profiled serves the Admin API with profiling on, on a listener whose
// limits are far shorter than a recording.
type profiled struct {
	t       *testing.T
	control *controller.Controller
	api     *Server
	url     string
	token   string
}

func serveProfiles(t *testing.T, permissions store.Permission, adjust func(*Server)) *profiled {
	t.Helper()
	c := openSeeded(t, storetest.Options{Administrator: "alice"}, func(database string) {
		db, err := sql.Open("sqlite", store.DatabaseURI(database))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE administrator SET permissions = ? WHERE name = 'alice'", permissions); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	})
	s := testServer(c)
	s.config.Profiling = true
	if adjust != nil {
		adjust(s)
	}
	token, _, err := s.sessions.Create(t.Context(), "alice", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	listener := httptest.NewUnstartedServer(s.Handler())
	listener.Config.ReadTimeout = 300 * time.Millisecond
	listener.Config.WriteTimeout = 300 * time.Millisecond
	listener.Start()
	t.Cleanup(listener.Close)
	return &profiled{t: t, control: c, api: s, url: listener.URL, token: token}
}

type profileReply struct {
	code   int
	header http.Header
	body   []byte
	err    error
}

func (p *profiled) get(ctx context.Context, path string) profileReply {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url+"/admin/profiles/"+path, nil)
	if err != nil {
		return profileReply{err: err}
	}
	p.sign(r)
	resp, err := (&http.Client{Timeout: 2 * maxRecording * time.Second}).Do(r)
	if err != nil {
		return profileReply{err: err}
	}
	body, err := io.ReadAll(resp.Body)
	return profileReply{resp.StatusCode, resp.Header, body, errors.Join(err, resp.Body.Close())}
}

func (p *profiled) sign(r *http.Request) {
	r.Host = "127.0.0.1:1"
	r.AddCookie(&http.Cookie{Name: sessionCookie, Value: p.token})
}

// refused returns the answer to a request that records nothing. It goes past
// the listener, whose limits a busy host exceeds even for a refusal.
func (p *profiled) refused(path string) (int, string) {
	r := httptest.NewRequestWithContext(p.t.Context(), http.MethodGet, "/admin/profiles/"+path, nil)
	p.sign(r)
	w := httptest.NewRecorder()
	p.api.Handler().ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// begin starts the longest recording of name and returns once it runs, with
// the reply it ends in.
func (p *profiled) begin(ctx context.Context, name string) <-chan profileReply {
	p.t.Helper()
	reply := make(chan profileReply, 1)
	go func() { reply <- p.get(ctx, name+"?seconds="+strconv.Itoa(maxRecording)) }()
	gatewaytest.WaitFor(p.t, time.Now().Add(10*time.Second), "the recording to begin", func() bool { return len(p.api.recordings) == 1 })
	return reply
}

// ended returns the reply of a recording that must end long before its time.
func ended(t *testing.T, reply <-chan profileReply) profileReply {
	t.Helper()
	select {
	case r := <-reply:
		return r
	case <-time.After(maxRecording * time.Second / 3):
		t.Fatal("the recording went on")
		return profileReply{}
	}
}

// whole returns the content of a complete pprof profile.
func whole(t *testing.T, r profileReply) []byte {
	t.Helper()
	if r.err != nil || r.code != http.StatusOK {
		t.Fatalf("profile: %d %v %+.200q", r.code, r.err, r.body)
	}
	unzip, err := gzip.NewReader(bytes.NewReader(r.body))
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(unzip)
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// Serial: Go records one CPU profile and one trace at a time for the whole process.
func TestProfiles(t *testing.T) {
	p := serveProfiles(t, store.PermAll, nil)
	for name, holds := range map[string]string{
		"cpu?seconds=1": "nanoseconds", "heap": "inuse_space", "allocs": "alloc_space",
		"goroutine": "goroutine", "block": "contentions", "mutex": "contentions",
	} {
		r := p.get(t.Context(), name)
		if content := whole(t, r); !bytes.Contains(content, []byte(holds)) {
			t.Errorf("%s: no %q in the profile", name, holds)
		}
		file, _, _ := strings.Cut(name, "?")
		checkDownload(t, r, file+".pprof")
	}
	r := p.get(t.Context(), "trace?seconds=1")
	if r.err != nil || r.code != http.StatusOK || !bytes.HasPrefix(r.body, []byte("go 1.")) {
		t.Fatalf("trace: %d %v", r.code, r.err)
	}
	checkDownload(t, r, "trace.out")

	for path, want := range map[string]int{
		"cmdline": http.StatusNotFound, "cpu?seconds=0": http.StatusBadRequest, "cpu?seconds=61": http.StatusBadRequest,
		"trace?seconds=01": http.StatusBadRequest, "cpu?second=1": http.StatusBadRequest, "heap?seconds=1": http.StatusBadRequest,
	} {
		if code, body := p.refused(path); code != want {
			t.Errorf("%s: %d %+.200q, want %d", path, code, body, want)
		}
	}
}

func checkDownload(t *testing.T, r profileReply, file string) {
	t.Helper()
	if got := r.header.Get("Content-Disposition"); got != `attachment; filename="`+file+`"` {
		t.Errorf("Content-Disposition %q, want the file %s", got, file)
	}
	if r.header.Get("Content-Type") != "application/octet-stream" || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: headers %v", file, r.header)
	}
}

func TestProfilesOffByDefault(t *testing.T) {
	t.Parallel()
	p := serveProfiles(t, store.PermAll, func(s *Server) { s.config.Profiling = false })
	if code, body := p.refused("heap"); code != http.StatusNotFound {
		t.Fatalf("profiling off: %d %s", code, body)
	}
}

func TestProfilesNeedEveryPermission(t *testing.T) {
	t.Parallel()
	for _, missing := range []store.Permission{store.PermRead, store.PermReadHistory, store.PermManageSubjects, store.PermManagePolicy} {
		p := serveProfiles(t, store.PermAll&^missing, nil)
		if code, body := p.refused("heap"); code != http.StatusForbidden {
			t.Errorf("without %v: %d %s", missing.Names(), code, body)
		}
	}
}

// Every fetch is in the security log, also when the settings leave out reads
// of its path.
func TestProfilesAreRecorded(t *testing.T) {
	t.Parallel()
	p := serveProfiles(t, store.PermAll, func(s *Server) { s.config.IgnoredReads = []string{"/admin/profiles/heap"} })
	whole(t, p.get(t.Context(), "heap"))
	if err := p.control.Audit().Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(p.control.Audit().Path())
	if err != nil {
		t.Fatal(err)
	}
	if want := `"kind":"admin.read","method":"GET","path":"/admin/profiles/heap","actor":"alice"`; !strings.Contains(string(data), want) {
		t.Fatalf("no record with %s in:\n%s", want, data)
	}
}

// Serial: Go records one CPU profile at a time for the whole process.
func TestOneRecordingAtATime(t *testing.T) {
	p := serveProfiles(t, store.PermAll, nil)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	first := p.begin(ctx, "cpu")
	for _, name := range []string{"cpu", "trace"} {
		if code, body := p.refused(name + "?seconds=1"); code != http.StatusConflict || !strings.Contains(body, `"busy"`) {
			t.Errorf("%s during a CPU profile: %d %+.200q", name, code, body)
		}
	}
	// A client that leaves ends its recording, so the next one can begin.
	leave()
	if r := ended(t, first); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("the client that left got %d %v", r.code, r.err)
	}
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the recording to end", func() bool { return len(p.api.recordings) == 0 })
	whole(t, p.get(t.Context(), "cpu?seconds=1"))
}

// Serial: Go records one CPU profile at a time for the whole process.
func TestSessionEndCutsProfile(t *testing.T) {
	for name, end := range map[string]func(*profiled){
		"signed out": func(p *profiled) { p.api.sessions.SignOut(p.token) },
		"idle":       nil, // the table's idle limit ends it
	} {
		p := serveProfiles(t, store.PermAll, func(s *Server) {
			if end == nil {
				s.sessions = session.New(2*time.Second, time.Hour, 1, func(session.Ended) {})
			}
		})
		reply := p.begin(t.Context(), "cpu")
		if end != nil {
			end(p)
		}
		if r := ended(t, reply); r.err == nil || len(r.body) != 0 {
			t.Errorf("%s: the ended session got %d with %d bytes", name, r.code, len(r.body))
		}
	}
}

// Serial: Go records one CPU profile at a time for the whole process.
func TestStopEndsProfile(t *testing.T) {
	p := serveProfiles(t, store.PermAll, nil)
	reply := p.begin(t.Context(), "cpu")
	p.control.BeginStop()
	whole(t, ended(t, reply))
}

// stuckWriter is a client that stopped reading: every write fails at its
// deadline.
type stuckWriter struct{ brokenWriter }

func (*stuckWriter) SetWriteDeadline(time.Time) error { return nil }

// Serial: Go records one trace at a time for the whole process.
func TestStalledClientEndsTrace(t *testing.T) {
	c := openController(t)
	s := testServer(c)
	token, created, err := s.sessions.Create(t.Context(), "ops", 1, time.Now(), acceptSession)
	if err != nil {
		t.Fatal(err)
	}
	aborted := make(chan any, 1)
	go func() {
		defer func() { aborted <- recover() }()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/admin/profiles/trace?seconds=60", nil)
		r.SetPathValue("name", "trace")
		s.handleProfile(&stuckWriter{brokenWriter{header: http.Header{}}}, r, caller{session: created, token: token})
	}()
	select {
	case cause := <-aborted:
		if err, ok := cause.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("the trace ended with %v, want http.ErrAbortHandler", cause)
		}
	case <-time.After(maxRecording * time.Second / 3):
		t.Fatal("the trace of a stalled client went on")
	}
}
