// Benchmarks of the monitor's request-path and control-plane costs and the
// metrics answer's write-failure test. The benchmarks record a request, read
// the window, scrape metrics and scan the security log; each compares one
// workload before and after a change.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// benchEvent is a forwarded request of a signed-in account with two roles.
func benchEvent(i int) audit.Event {
	e := audit.Event{Kind: "request.forwarded", RequestID: fmt.Sprintf("%032x", i), Time: time.Now(), Method: "GET", Path: "/orders/1001/items",
		Operation: "orders.read", API: "orders", Subject: "user-1", Roles: []string{"reader", "support"},
		ClientAddress: "192.0.2.10", Decision: "forwarded", Stage: "FORWARD", Status: http.StatusOK, Generation: "g-1", DurationMS: 1.2, UpstreamMS: 0.8}
	e.Stages[audit.StageCanonical] = audit.StagePass
	return e
}

// BenchmarkRecord is the per-request cost of recording with no live view.
func BenchmarkRecord(b *testing.B) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	event := benchEvent(1)
	b.ReportAllocs()
	for b.Loop() {
		o.Record(event)
	}
}

// BenchmarkRecordParallel records from every core at once.
func BenchmarkRecordParallel(b *testing.B) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	event := benchEvent(1)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			o.Record(event)
		}
	})
}

// BenchmarkSpike evaluates the refusal-spike alert over a full ring.
func BenchmarkSpike(b *testing.B) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	fillObservations(o, policy.DefaultWindow, time.Now())
	b.ReportAllocs()
	for b.Loop() {
		RefusalSpike(o, time.Now())
	}
}

// BenchmarkScrape serves /metrics with the series cap filled.
func BenchmarkScrape(b *testing.B) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	for i := range maxSeries {
		event := benchEvent(i)
		event.Operation = fmt.Sprintf("orders.op%d", i)
		o.Record(event)
	}
	handler := Metrics(o, func() []Gauge { return nil })
	b.ReportAllocs()
	for b.Loop() {
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if recorder.Code != http.StatusOK {
			b.Fatalf("status %d, want %d", recorder.Code, http.StatusOK)
		}
	}
}

type brokenWriter struct {
	header http.Header
}

func (b *brokenWriter) Header() http.Header { return b.header }

func (b *brokenWriter) Write([]byte) (int, error) {
	return 0, errors.New("connection reset")
}

func (b *brokenWriter) WriteHeader(int) {}

func TestMetricsWriteFailure(t *testing.T) {
	defer func() {
		recovered := recover()
		err, ok := recovered.(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", recovered)
		}
	}()
	writer := &brokenWriter{header: http.Header{}}
	handler := Metrics(New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs), func() []Gauge { return nil })
	handler.ServeHTTP(writer, httptest.NewRequest(http.MethodGet, "/metrics", nil))
}

// benchLog writes an audit file of about size bytes of request records.
func benchLog(b *testing.B, size int) string {
	b.Helper()
	var text strings.Builder
	for i := 0; text.Len() < size; i++ {
		fmt.Fprintf(&text, `{"schema":8,"event_id":"e%d","time":%q,"seq":%d,"kind":"request.forwarded","request_id":"r%d","stage":"FORWARD","decision":"forwarded","status":200,"method":"GET","path":"/orders/%d","operation":"orders.read","api":"orders","subject":"user-%d","roles":["reader"],"client_address":"192.0.2.10","duration_ms":1.5,"generation":"g-1","pad":"%s"}`+"\n",
			i, time.Now().Add(-2*time.Hour).Add(time.Duration(i)*time.Millisecond).UTC().Format(time.RFC3339Nano), i, i, i, i%50, strings.Repeat("x", 200))
	}
	path := filepath.Join(b.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	return path
}

func BenchmarkPermitUse(b *testing.B) {
	o := New(time.Now(), policy.DefaultWindow, policy.DefaultAPIs)
	now := time.Now()
	used := make(map[[2]string]time.Time, 64)
	for i := range 64 {
		used[[2]string{"reader", fmt.Sprintf("orders.op%d", i)}] = now
	}
	o.LoadPermitUse(PermitSnapshot{Since: now.Add(-2 * time.Hour), Requests: 1000, Used: used}, now)
	b.ReportAllocs()
	for b.Loop() {
		_ = o.PermitUseSnapshot(now)
	}
}

// BenchmarkSearchArchive finds the newest request of a log with 100 archived
// files of one full block each.
func BenchmarkSearchArchive(b *testing.B) {
	dir := b.TempDir()
	archive := filepath.Join(dir, "archive")
	log := audit.OpenAudit(filepath.Join(dir, "audit.log"), audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true, Storage: audit.Storage{Archive: archive}})
	b.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			b.Error(err)
		}
	})
	content, err := os.ReadFile(benchLog(b, 1<<20-1<<10))
	if err != nil {
		b.Fatal(err)
	}
	for n := range 100 {
		path := filepath.Join(archive, fmt.Sprintf("audit.log.%d", n+1))
		if err := os.WriteFile(path, content, 0o600); err != nil {
			b.Fatal(err)
		}
		replacePacked(b, path)
	}
	if err := log.Commit(b.Context(), benchEvent(1)); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if result, err := SearchLog(b.Context(), log, nil, Query{}, 1, PageScan); err != nil || len(result.Items) != 1 {
			b.Fatal(len(result.Items), err)
		}
	}
}

// BenchmarkSearchExport scans 32 MiB for a record that is not there.
func BenchmarkSearchExport(b *testing.B) {
	path := benchLog(b, 32<<20)
	query, _ := ParseQuery(map[string][]string{"ref": {"absent"}})
	b.ReportAllocs()
	for b.Loop() {
		if _, err := searchPaths(context.Background(), []string{path}, nil, query, ExportRows, ExportScan); err != nil {
			b.Fatal(err)
		}
	}
}
