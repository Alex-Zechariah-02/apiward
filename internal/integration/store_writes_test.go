// Concurrent writes, lock contention and recorded rejections.

package integration

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Concurrent changes against one revision and lock contention. One
// change applies, every other is refused as stale without waiting, and an
// operator command against the running gateway's database fails at once.
func TestConcurrencyAndLockContention(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	const writers = 20
	code, staged, body := e.Stage(harness, e.ProtectedPolicy(), `"r1"`, "concurrent-base-candidate")
	if code != http.StatusCreated {
		t.Fatalf("stage: %d %s", code, body)
	}
	codes := make([]int, writers)
	outcomes := make([]controller.Outcome, writers)
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			codes[i], outcomes[i], _ = e.Activate(harness, staged.Candidate, 60, `"r1"`, fmt.Sprintf("concurrent-activation-%04d", i))
		})
	}
	wg.Wait()
	winner := -1
	conflicts := 0
	for i, code := range codes {
		switch code {
		case http.StatusOK:
			if winner >= 0 {
				t.Fatal("two activations won")
			}
			winner = i
		case http.StatusConflict:
			if outcomes[i].Reason != "PROVISIONAL_ACTIVE" {
				t.Errorf("losing activation reason %q", outcomes[i].Reason)
			}
			conflicts++
		default:
			t.Errorf("activation: %d %+v", code, outcomes[i])
		}
	}
	if winner < 0 || conflicts != writers-1 {
		t.Fatalf("winner %d conflicts %d", winner, conflicts)
	}
	if code, _, body := e.Resolve(harness, "confirm", outcomes[winner].Provisional, `"r1"`, "concurrent-base-confirm"); code != http.StatusOK {
		t.Fatalf("confirm: %d %s", code, body)
	}
	// The Dashboard's polled status read is on the default ignore list; it is
	// read first, so its record, were one written, would precede the policy
	// read's.
	if code, _, _ := e.As(harness, "GET", "/admin/status", ""); code != http.StatusOK {
		t.Fatalf("status read: %d", code)
	}
	code, body, header := e.As(harness, "GET", "/admin/policy", "")
	revision := fromJSON[store.RevisionInfo](t, body)
	if code != http.StatusOK || header.Get("ETag") != `"r2"` || revision.ID != 2 {
		t.Fatalf("policy after activation race: %d %s", code, body)
	}

	// The running gateway is the audit log's only writer. An operator command
	// refused by the lock must not touch it, even when the log ends in a
	// record the gateway is still writing.
	reads := e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, "admin.read") >= 1 })
	if slices.ContainsFunc(reads, func(ev map[string]any) bool { return ev["kind"] == "admin.read" && ev["path"] == "/admin/status" }) {
		t.Fatal("the ignored status read was recorded")
	}
	partial := `{"schema":4,"kind":"request.admitted","id":"in-progress`
	file, err := os.OpenFile(e.AuditLog, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	end, err := audit.End(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteAt([]byte(partial), end); err != nil {
		t.Fatal(err)
	}
	file.Close()
	for _, command := range [][]string{
		{"enrol", "--admin", "late", "--permissions", "read"},
		{"backup", "--output", filepath.Join(e.Dir, "busy.db")},
	} {
		started := time.Now()
		out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, command[0], command[1:]...)
		if code == 0 || !strings.Contains(out, "held by another gateway process") {
			t.Errorf("%s while the gateway runs: %d %s", command[0], code, out)
		}
		if elapsed := time.Since(started); elapsed > 10*time.Second {
			t.Errorf("%s waited %s for the lock", command[0], elapsed)
		}
	}
	data, err := os.ReadFile(e.AuditLog)
	if err != nil || !strings.HasSuffix(string(audit.Content(data)), "\n"+partial) {
		t.Errorf("a refused operator command wrote to the running gateway's audit log: %q", data[max(0, len(data)-200):])
	}
	e.Stop()
	for query, want := range map[string]int{
		`SELECT COUNT(*) FROM revision`: 2,
		`SELECT COUNT(*) FROM transition WHERE kind = 'cpa.activate' AND outcome = 'rejected'`: writers - 1,
		`SELECT COUNT(*) FROM enrolment`: 0,
	} {
		if n := gatewaytest.QueryInt(t, e.Database, query); n != want {
			t.Errorf("%s = %d, want %d", query, n, want)
		}
	}
	matches, err := filepath.Glob(filepath.Join(e.Dir, "busy.db*"))
	if err != nil {
		t.Fatalf("busy.db glob: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("a refused backup left files: %v", matches)
	}
}

// A refused mutation is recorded as rejected with its reason and
// actor, and nothing it asked for is stored.
func TestRejectedMutationsAreRecorded(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	_, readerPassword := addAdmin(e, gatewaytest.Binaries.Plain, "reader", "read,read_history")
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	reader := e.MustLogin("reader", readerPassword)

	// Stale and invalid: recorded in history. Unauthorised: refused before
	// the controller, recorded as an audit denial only.
	e.Stage(harness, e.ProtectedPolicy(), `"r7"`, "rejected-stale-01")
	invalid := e.ProtectedPolicy()
	invalid.Permits = append(invalid.Permits, policy.Permit{Role: "ROOT", Operation: "read-a"})
	e.Stage(harness, invalid, `"r1"`, "rejected-invalid-01")
	if code, _, _ := e.As(reader, http.MethodPut, "/admin/blocked-accounts/carol", `{"reason":"contain"}`,
		"If-Match", `"r1"`, "Idempotency-Key", "rejected-unauthorised"); code != http.StatusForbidden {
		t.Fatalf("reader's change: %d", code)
	}

	code, body, _ := e.As(reader, http.MethodGet, "/admin/history", "")
	history := fromJSON[struct {
		Items []store.HistoryEntry `json:"items"`
	}](t, body)
	if code != http.StatusOK {
		t.Fatalf("history: %d %s", code, body)
	}
	reasons := map[string]string{}
	for _, entry := range history.Items {
		if entry.Kind == "candidate.create" {
			if entry.Outcome != "rejected" || entry.Actor != gatewaytest.HarnessAdmin || entry.Revision != 0 || entry.PublishedAt != nil {
				t.Errorf("history entry %+v", entry)
			}
			reasons[entry.ID] = entry.Reason
		}
	}
	want := map[string]string{"admin:harness:rejected-stale-01": "PRECONDITION_FAILED", "admin:harness:rejected-invalid-01": "UNKNOWN_REFERENCE"}
	if fmt.Sprint(reasons) != fmt.Sprint(want) {
		t.Fatalf("recorded refusals %v, want %v", reasons, want)
	}
	// The denial is queued for the log after the answer is sent, so wait for
	// it as well as for the earlier rejections.
	readerDenied := func(ev map[string]any) bool {
		return ev["kind"] == "admin.denied" && ev["actor"] == "reader" && ev["reason"] == "permission"
	}
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, audit.TransitionRejected) >= 2 && slices.ContainsFunc(events, readerDenied)
	})
	for _, ev := range events {
		if ev["kind"] == audit.TransitionRejected && ev["actor"] != gatewaytest.HarnessAdmin {
			t.Errorf("rejection event %v", ev)
		}
	}
	if !slices.ContainsFunc(events, readerDenied) {
		t.Error("the reader's refused change was not recorded as a denial")
	}
	if s := e.Status(); s.Revision != 1 {
		t.Fatalf("refusals changed the revision to %d", s.Revision)
	}
	encoded, err := json.Marshal(history)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "rejected-unauthorised") {
		t.Fatal("an unauthorised request reached the controller's history")
	}
}
