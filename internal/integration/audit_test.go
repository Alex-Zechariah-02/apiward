// Audit decision classes and unrecorded bodies.

package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// auditRecords reads every record of the rotated audit files, oldest first,
// then of the active file up to its logical end, failing on any line that is
// not one JSON record. A rotated file must hold no zero tail.
func auditRecords(e *gatewaytest.Env) []map[string]any {
	e.T.Helper()
	// The archiver can move a rotated file between the listing and its read;
	// the files are then listed again, a few times at most.
	for range 5 {
		if records, moved := readAuditFiles(e); !moved {
			return records
		}
	}
	e.T.Fatal("rotated audit files kept moving while they were read")
	return nil
}

// readAuditFiles reads the records of the log's files, reporting moved when a
// listed file was gone by the time it was opened.
func readAuditFiles(e *gatewaytest.Env) (records []map[string]any, moved bool) {
	e.T.Helper()
	files := append(e.RotatedAudit(), e.AuditLog)
	for _, file := range files {
		reader, err := audit.OpenRecords(file)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, true
		}
		if err != nil {
			e.T.Fatal(err)
		}
		raw, err := io.ReadAll(reader)
		if closeErr := reader.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			e.T.Fatal(err)
		}
		data := audit.Content(raw)
		// Splitting nothing yields one empty line, which is no record.
		if len(data) == 0 {
			continue
		}
		for line := range bytes.SplitSeq(bytes.TrimSuffix(data, []byte("\n")), []byte("\n")) {
			var record map[string]any
			if err := json.Unmarshal(line, &record); err != nil {
				e.T.Fatalf("%s holds a line that is not one record: %q", file, line)
			}
			records = append(records, record)
		}
	}
	return records, false
}

// An active audit file just made by rotation holds no record yet: it reads as
// none, not as one line that is not a record.
func TestAuditRecordsReadsAnEmptyActiveFile(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	if err := os.WriteFile(e.AuditLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if records := auditRecords(e); len(records) != 0 {
		t.Fatalf("%d records in an empty file", len(records))
	}
}

// Every decision class produces its own event with trusted attribution:
// a server timestamp, the captured generation, the operation, the verified
// subject only after verification, and the stages that actually ran.
// Publication events carry the transition and revision, and no event kind
// of an unimplemented component appears.
func TestEventsCoverEveryDecisionClass(t *testing.T) {
	t.Parallel()
	e, fixtures := newFixtureEnv(t)
	e.Start(gatewaytest.Binaries.Fault) // publication below uses the test publication hook
	started := time.Now().UTC()

	tight := withRate(gatewaytest.FixturePolicy(fixtures), storetest.Rate(1, 60))
	published, code := e.Publish(controller.Change{ID: "tight", Expected: 1, Policy: gatewaytest.MustJSON(tight)})
	if code != http.StatusOK {
		t.Fatalf("publish: %d %+v", code, published)
	}
	if rejected, code := e.Publish(controller.Change{ID: "broken", Expected: published.Revision, Policy: gatewaytest.MustJSON(withRate(tight, storetest.Rate(0, 60)))}); code != http.StatusBadRequest || rejected.Reason != "INVALID_VALUE" {
		t.Fatalf("invalid publish: %d %+v", code, rejected)
	}
	g := e.Status().Generation

	staff := gatewaytest.Bearer(t, "staff-01")
	cases := []struct {
		name, method, path, body string
		header                   []string
		status                   int
		stage, reason, subject   string
		evaluated                []string // stages expected PASS before the terminal one
	}{
		{"authentication", "GET", "/orders", "", nil, http.StatusUnauthorized, "JWT", "missing_credential", "", nil},
		{"authorisation", "GET", "/reports/sales", "", staff, http.StatusForbidden, "RBAC", "no_permit", "staff-01", []string{"JWT"}},
		{"admitted under quota", "GET", "/orders", "", staff, http.StatusOK, "", "", "staff-01", nil},
		{"rate", "GET", "/orders", "", staff, http.StatusTooManyRequests, "RATE", "quota_exceeded", "staff-01", []string{"JWT", "RBAC"}},
		{"validation", "PATCH", "/inventory/items/ITM-001", `{"delta":"x"}`, staff, http.StatusBadRequest, "VALIDATION", "schema_mismatch", "staff-01", []string{"JWT", "RBAC", "RATE", "BODY"}},
		{"routing", "GET", "/billing", "", staff, http.StatusNotFound, "ROUTE", "", "", nil},
	}
	for _, tc := range cases {
		contentType := ""
		if tc.body != "" {
			contentType = "application/json"
		}
		resp, body := e.Exchange(tc.method, tc.path, contentType, tc.body, tc.header...)
		if resp.StatusCode != tc.status {
			t.Fatalf("%s: %d %s", tc.name, resp.StatusCode, body)
		}
		if tc.status == http.StatusOK {
			continue
		}
		_, id := gatewaytest.RequestID(resp, body)
		events := e.RequestEvents(id, 1)
		if len(events) != 1 {
			t.Fatalf("%s: %d events", tc.name, len(events))
		}
		ev := events[0]
		subject := ""
		if value, present := ev["subject"]; present {
			text, ok := value.(string)
			if !ok {
				t.Fatalf("%s: subject %v is %T, want string", tc.name, value, value)
			}
			subject = text
		}
		reason := ""
		if value, present := ev["reason"]; present {
			text, ok := value.(string)
			if !ok {
				t.Fatalf("%s: reason %v is %T, want string", tc.name, value, value)
			}
			reason = text
		}
		if ev["kind"] != audit.RequestRejected || ev["stage"] != tc.stage || reason != tc.reason || subject != tc.subject {
			t.Errorf("%s: event %v", tc.name, ev)
		}
		if tc.stage != "ROUTE" && ev["generation"] != g {
			t.Errorf("%s: generation %v, want %s", tc.name, ev["generation"], g)
		}
		timestamp, ok := ev["time"].(string)
		if !ok {
			t.Fatalf("%s: time %v is %T, want string", tc.name, ev["time"], ev["time"])
		}
		stamp, err := time.Parse(time.RFC3339Nano, timestamp)
		if err != nil || !strings.HasSuffix(timestamp, "Z") || stamp.Before(started.Add(-time.Second)) || stamp.After(time.Now().Add(time.Second)) {
			t.Errorf("%s: time %v is not a current server UTC time", tc.name, ev["time"])
		}
		// Stages after the terminal one were not evaluated.
		stages := stagesOf(t, ev)
		after := false
		for _, name := range audit.StageNames() {
			if name == tc.stage {
				after = true
				continue
			}
			if after && stages[name] != audit.StageNotRun {
				t.Errorf("%s: stage %s after the terminal stage reported %v", tc.name, name, stages[name])
			}
		}
		for _, name := range tc.evaluated {
			if stages[name] != audit.StagePass {
				t.Errorf("%s: stage %s %v, want PASS", tc.name, name, stages[name])
			}
		}
	}

	events := e.AuditEvents()
	kinds := map[string]bool{}
	var ids []string
	for _, ev := range events {
		kind, ok := ev["kind"].(string)
		if !ok {
			t.Fatalf("event kind %v is %T, want string", ev["kind"], ev["kind"])
		}
		kinds[kind] = true
		id, ok := ev["event_id"].(string)
		if !ok {
			t.Fatalf("event_id %v is %T, want string", ev["event_id"], ev["event_id"])
		}
		ids = append(ids, id)
	}
	if len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
		t.Fatal("event identities repeat")
	}
	for kind := range kinds {
		known := slices.Contains([]string{audit.RequestAdmitted, audit.RequestForwarded, audit.RequestRejected, "controller.reconciled",
			audit.TransitionIntent, "transition.published", audit.TransitionRejected, "account.block", "admin.authenticated", "admin.read", "gateway.started", "gateway.key", "audit.reconciled", audit.RequestUnknown}, kind)
		if !known {
			t.Errorf("unexpected event kind %s", kind)
		}
	}
	intent := findTransition(events, audit.TransitionIntent, "tight")
	done := findTransition(events, "transition.published", "tight")
	failed := findTransition(events, audit.TransitionRejected, "broken")
	if intent == nil || done == nil || done["revision"] != float64(published.Revision) || done["generation"] != published.Generation ||
		done["actor"] != gatewaytest.HarnessAdmin || failed == nil || failed["reason"] != "INVALID_VALUE" {
		t.Fatalf("publication events: intent %v published %v rejected %v", intent, done, failed)
	}
}

func withRate(p policy.Policy, r *policy.RateRule) policy.Policy {
	p.Operations = slices.Clone(p.Operations)
	for i := range p.Operations {
		if p.Operations[i].ID == "orders.list" {
			p.Operations[i].Rate = r
		}
	}
	return p
}

func findTransition(events []map[string]any, kind, id string) map[string]any {
	for _, ev := range events {
		if ev["kind"] == kind && ev["transition"] == id {
			return ev
		}
	}
	return nil
}

// Request bodies, header values and validator messages never reach the
// audit log, whether the request was refused or forwarded.
func TestBodiesAndHeaderValuesNeverRecorded(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.KeywordPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	secrets := []string{"BODY-SECRET-1", "BODY-SECRET-2", "HEADER-SECRET-3", "hunter2"}
	key := "Idempotency-Key: HEADER-SECRET-3\r\n"
	item := func(headers, body string) string {
		return fmt.Sprintf("POST /a/item HTTP/1.1\r\nHost: gw\r\nConnection: close\r\nContent-Type: application/json\r\nX-Api-Key: hunter2\r\n%sContent-Length: %d\r\n\r\n%s", headers, len(body), body)
	}
	for i, request := range []string{
		item(key, `{"kind":"alpha","count":1,"note":"BODY-SE"}`),               // forwarded
		item(key, `{"kind":"alpha","count":1,"password":"BODY-SECRET-1"}`),     // unknown field
		item(key, `{"kind":"BODY-SECRET-2","count":1}`),                        // enumeration
		item(key, `{"kind":"alpha","count":1,"note":"BODY-SECRET-1\n{"`),       // malformed
		item("Idempotency-Key: short\r\n", `{"kind":"alpha","count":1}`),       // header schema
		item(key, `{"kind":"alpha","count":1,"meta":{"tag":"BODY-SECRET-2"}}`), // nested
	} {
		status, body := e.RawExchange(request, false)
		want := http.StatusBadRequest
		if i == 0 {
			want = http.StatusOK
		}
		if status != want {
			t.Fatalf("probe %d: %d %s", i, status, body)
		}
	}
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, audit.RequestRejected) == 5 && gatewaytest.CountKind(events, audit.RequestForwarded) == 1
	})
	if gatewaytest.CountKind(events, audit.RequestRejected) != 5 || gatewaytest.CountKind(events, audit.RequestForwarded) != 1 {
		t.Fatalf("events %v", events)
	}
	raw, err := os.ReadFile(e.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	for i, secret := range append(secrets, "BODY-SE", "password", "jsonschema", "minLength", "enum") {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("audit log contains secret %d", i)
		}
	}
	e.AssertReceipts(1, 0, 0)
}
