// Audit rotation, retention, settings and queue bound.

package integration

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The active file is rotated before it would exceed its size, records are
// never lost or split, and with refuse opted in and the archive
// unavailable, when the retained files are full the gateway stops
// admitting rather than deleting evidence. An operator who moves the files
// away and restarts restores admission.
func TestAuditRotationAndRetention(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	// A file where the archive folder should be: nothing is moved.
	blocked := filepath.Join(e.Dir, "blocked")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	const maxBytes = 8192
	e.WriteConfig(gatewaytest.ConfigOptions{Audit: map[string]any{"audit_max_bytes": maxBytes, "audit_max_files": 3,
		"audit_when_full": "refuse", "audit_compress": false, "audit_archive": blocked}})
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	e.Status() // signs the harness in while the log has room

	// Concurrent clients until admission stops.
	var mu sync.Mutex
	refused := 0
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 200 {
				resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
				mu.Lock()
				switch resp.StatusCode {
				case http.StatusOK:
				case http.StatusServiceUnavailable:
					refused++
				default:
					t.Errorf("status %d %s", resp.StatusCode, body)
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	forwarded := e.A.Receipts()
	if refused == 0 {
		t.Fatal("admission never stopped although retention was full")
	}
	if !e.Status().AuditFailed {
		t.Fatal("full retention not reported")
	}
	e.Stop()

	rotated := gatewaytest.RotatedAudit(t, e.AuditLog)
	if len(rotated) != 2 {
		t.Fatalf("rotated files %v", rotated)
	}
	for _, file := range append(rotated, e.AuditLog) {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// One batch may finish a file: at most audit.BatchSize records past
		// the limit, none longer than the longest written.
		longest := 0
		for line := range bytes.Lines(data) {
			longest = max(longest, len(line))
		}
		if len(data) > maxBytes+audit.BatchSize*longest {
			t.Errorf("%s holds %d bytes, records up to %d bytes", file, len(data), longest)
		}
	}

	// Every forwarded request has exactly one admission record across the
	// files, and each new file starts with a rotation marker naming its
	// predecessor.
	records := auditRecords(e)
	seen := map[string]int{}
	for _, r := range records {
		if r["kind"] == "request.admitted" {
			requestID, ok := r["request_id"].(string)
			if !ok {
				t.Fatalf("admission request_id %v is %T, want string", r["request_id"], r["request_id"])
			}
			seen[requestID]++
		}
	}
	for _, r := range forwarded {
		if seen[r.RequestID] != 1 {
			t.Fatalf("forwarded request %q has %d admission records", r.RequestID, seen[r.RequestID])
		}
	}
	for i, file := range []string{rotated[1], e.AuditLog} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		first, _, _ := bytes.Cut(data, []byte("\n"))
		var marker map[string]any
		if err := json.Unmarshal(first, &marker); err != nil {
			t.Fatal(err)
		}
		if marker["kind"] != "audit.rotated" || marker["file"] != filepath.Base(rotated[i]) {
			t.Fatalf("%s starts with %s", file, first)
		}
	}

	// The operator archives the rotated files and restarts.
	archive := filepath.Join(e.Dir, "archive")
	if err := os.Mkdir(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range rotated {
		if err := os.Rename(file, filepath.Join(archive, filepath.Base(file))); err != nil {
			t.Fatal(err)
		}
	}
	e.Start(gatewaytest.Binaries.Plain)
	if code, _ := e.Get("/a/x"); code != http.StatusOK || e.Status().AuditFailed {
		t.Fatalf("after archiving: %d", code)
	}
	t.Logf("%d forwarded, %d refused once retention was full; %d records retained", len(forwarded), refused, len(records))
}

// A crash during rotation, after the rename, loses no acknowledged record:
// the renamed file holds them and the restarted gateway continues.
func TestCrashDuringRotation(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	e.Interruptible = true // stopped gracefully before its records are read
	e.WriteConfig(gatewaytest.ConfigOptions{Audit: map[string]any{"audit_max_bytes": 4096, "audit_max_files": 4}})
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=audit-after-rename")

	for range 100 {
		req, err := http.NewRequest(http.MethodGet, "http://"+e.DataAddr+"/a/x", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			break
		}
		resp.Body.Close()
	}
	if code := e.WaitExit(); code != fault.ExitCode {
		t.Fatalf("exit code %d", code)
	}
	forwarded := e.A.Receipts()
	if len(forwarded) == 0 {
		t.Fatal("no request was forwarded before the rotation")
	}
	if renamed := gatewaytest.RotatedAudit(t, e.AuditLog); len(renamed) != 1 {
		t.Fatalf("renamed files: %v", renamed)
	}
	e.Start(gatewaytest.Binaries.Plain)
	if code, _ := e.Get("/a/x"); code != http.StatusOK {
		t.Fatalf("after restart: %d", code)
	}
	// A stopped writer leaves only complete records to read.
	e.Shutdown()
	records := auditRecords(e)
	admitted := map[string]bool{}
	for _, r := range records {
		if r["kind"] == "request.admitted" {
			requestID, ok := r["request_id"].(string)
			if !ok {
				t.Fatalf("admission request_id %v is %T, want string", r["request_id"], r["request_id"])
			}
			admitted[requestID] = true
		}
	}
	for _, r := range forwarded {
		if !admitted[r.RequestID] {
			t.Fatalf("forwarded request %s has no admission record after the crash", r.RequestID)
		}
	}
	e.AssertReceipts(len(forwarded)+1, 0, 0)
}

// Audit settings outside their bounds stop the gateway before any listener
// opens, rather than running with an unbounded or unusable audit file.
func TestAuditSettingsAtStartup(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		settings map[string]any
		cause    string
	}{
		{"file size below the bound", map[string]any{"audit_max_bytes": 1024}, "audit_max_bytes must be"},
		{"file size above the bound", map[string]any{"audit_max_bytes": 1 << 31}, "audit_max_bytes must be"},
		{"negative file size", map[string]any{"audit_max_bytes": -1}, "audit_max_bytes must be"},
		{"one file", map[string]any{"audit_max_files": 1}, "audit_max_files must be"},
		{"too many files", map[string]any{"audit_max_files": 1001}, "audit_max_files must be"},
		{"unknown setting", map[string]any{"audit_delete_oldest": true}, `unknown field \"audit_delete_oldest\"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := gatewaytest.NewEnv(t)
			e.WriteConfig(gatewaytest.ConfigOptions{Audit: tc.settings})
			gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
			e.Launch(gatewaytest.Binaries.Plain, []string{"run", "--config", e.Config})
			if code := e.WaitExit(); code == 0 {
				t.Fatalf("gateway ran with %v\n%s", tc.settings, e.Output)
			}
			if !strings.Contains(e.Output.String(), tc.cause) {
				t.Fatalf("refused for another reason, want %q:\n%s", tc.cause, e.Output)
			}
			if gatewaytest.Dialable(e.DataAddr) || gatewaytest.Dialable(e.Admin) {
				t.Fatal("a listener is open")
			}
		})
	}
}
