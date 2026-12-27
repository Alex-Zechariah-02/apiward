// One exchange through the real handler and audit log, and what it left in the log.

package pipeline

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// setup is what one exchange runs with: the public operations of API "a",
// the handler limits, an optional signer and the forwarder.
type setup struct {
	ops     []policy.Operation
	limits  Limits
	signer  *Signer
	forward Forward
	// gone makes every response body write fail, as for a client that went away.
	gone bool
	// held keeps the log's writer in the signature of its checkpoint while the
	// requests run, so no record is saved meanwhile. It needs a synctest bubble.
	held bool
}

// goneWriter is the response to a client that went away: every body write fails.
type goneWriter struct{ *httptest.ResponseRecorder }

func (goneWriter) Write([]byte) (int, error) { return 0, errors.New("the client went away") }

// public is a public operation of API "a".
func public(method, target string) policy.Operation {
	return policy.Operation{ID: strings.ToLower(method), API: "a", Method: method, Target: target, Access: "allow", Auth: "none"}
}

// open returns the handler for s with its log and the path of that.
func (s setup) open(t *testing.T) (*Handler, *audit.AuditLog, string) {
	t.Helper()
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Operations: s.ops,
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	settings := audit.Settings{MaxBytes: 1 << 20, MaxFiles: 2}
	if s.held {
		settings.Signer = func([]byte) (string, []byte, error) {
			<-time.After(time.Second)
			return "test", nil, nil
		}
	}
	log := audit.OpenAudit(path, settings)
	if s.forward == nil {
		s.forward = func(w http.ResponseWriter, _ *http.Request) error {
			w.WriteHeader(http.StatusOK)
			return nil
		}
	}
	h, err := New(Deps{Authority: keyedAuthority{fixedAuthority{g}, KeySnapshot{Signer: s.signer}}, Audit: log, Observations: monitor.New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs), Limiter: NewLimiter(policy.DefaultRateCounters), AuditTimeout: time.Second, Limits: s.limits, Forward: s.forward})
	if err != nil {
		t.Fatal(err)
	}
	return h, log, path
}

// exchange sends each request through one handler and returns the last
// answer, the request records written and what the last request panicked
// with, if anything.
func exchange(t *testing.T, s setup, requests ...*http.Request) (*httptest.ResponseRecorder, []map[string]any, any) {
	t.Helper()
	h, log, path := s.open(t)
	if s.held {
		synctest.Sleep(audit.CheckpointInterval)
	}
	var rec *httptest.ResponseRecorder
	var recovered any
	for _, r := range requests {
		rec = httptest.NewRecorder()
		var w http.ResponseWriter = rec
		if s.gone {
			w = goneWriter{rec}
		}
		func() {
			defer func() { recovered = recover() }()
			h.ServeHTTP(w, r)
		}()
	}
	if err := log.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var records []map[string]any
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		var e map[string]any
		if err := json.Unmarshal(lines.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if e["request_id"] != nil {
			records = append(records, e)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return rec, records, recovered
}

// quick reports whether a record's duration is that of an immediate request;
// a zero duration is left out of the record.
func quick(e map[string]any) bool {
	value, present := e["duration_ms"]
	ms, ok := value.(float64)
	return !present || (ok && ms >= 0 && ms < 10_000)
}

// last is the final record, or an empty one.
func last(records []map[string]any) map[string]any {
	if len(records) == 0 {
		return map[string]any{}
	}
	return records[len(records)-1]
}
