// After an unclean stop the next start marks the admissions without an
// outcome as unknown; a clean stop ends the file with audit.closed.

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRecoveryPersistsOutcomesBeyondQueueAllowance(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	count := RecordRoom(AuditQueueSize) + 1
	want := make(map[string]bool, count)
	var crashed bytes.Buffer
	encoder := json.NewEncoder(&crashed)
	now := time.Now().UTC()
	for range count {
		id := NewRequestID()
		want[id] = true
		if err := encoder.Encode(Event{Schema: EventSchema, Time: now, Kind: "request.admitted", RequestID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, crashed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, OutcomeWindow: time.Minute})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	reconciled := 0
	for _, event := range records(t, path) {
		switch event.Kind {
		case "request.outcome_unknown":
			if !want[event.RequestID] {
				t.Errorf("unexpected or duplicate recovered request %q", event.RequestID)
			}
			delete(want, event.RequestID)
		case "audit.reconciled":
			reconciled++
			if got := event.Counts["outcome_unknown"]; got != uint64(count) {
				t.Errorf("reconciled count %d, want %d", got, count)
			}
		}
	}
	if len(want) != 0 || reconciled != 1 {
		t.Fatalf("recovery missed %d outcomes; summary records %d, want 1", len(want), reconciled)
	}
}

func TestDisabledOutcomeWindowDoesNotReconcile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	admitted := NewRequestID()
	seed, err := json.Marshal(Event{Schema: EventSchema, Time: time.Now().UTC(), Kind: "request.admitted", RequestID: admitted})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(seed, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	held := false
	for _, event := range records(t, path) {
		if event.Kind == "request.outcome_unknown" || event.Kind == "audit.reconciled" {
			t.Fatalf("disabled outcome window emitted %q", event.Kind)
		}
		held = held || event.RequestID == admitted
	}
	if !held {
		t.Fatal("the log does not hold the admission it started with")
	}
}

func TestStartupRecoveryResumesWhenFolderHasRoom(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	seed, err := json.Marshal(Event{Schema: EventSchema, Time: time.Now().UTC(), Kind: "request.admitted", RequestID: NewRequestID()})
	if err != nil {
		t.Fatal(err)
	}
	seed = append(seed, '\n')
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	rotated := []string{
		filepath.Join(dir, "audit-2000-01-01T00-00-00.001.log"),
		filepath.Join(dir, "audit-2000-01-01T00-00-00.002.log"),
	}
	for _, name := range rotated {
		if err := os.WriteFile(name, seed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := OpenAudit(path, Settings{MaxBytes: int64(len(seed)), MaxFiles: len(rotated) + 1, Append: true, OutcomeWindow: time.Minute})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := a.OpenErr(); err != nil || !a.Failed() {
		t.Fatalf("startup at the folder bound: open error %v, failed %t", err, a.Failed())
	}
	for _, name := range rotated {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, time.Now().Add(5*spaceRetry), "startup recovery after freeing the folder", func() bool { return !a.Failed() })
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	files, err := RotatedFiles(path, "")
	if err != nil {
		t.Fatal(err)
	}
	paths := []string{path}
	for _, file := range files {
		paths = append(paths, file.Path())
	}
	unknown, summaries := 0, 0
	for _, name := range paths {
		for _, event := range records(t, name) {
			switch event.Kind {
			case "request.outcome_unknown":
				unknown++
			case "audit.reconciled":
				summaries++
			case "audit.loss":
				t.Errorf("retained startup work was counted as lost: %d", event.Lost)
			}
		}
	}
	if unknown != 1 || summaries != 1 {
		t.Fatalf("recovery wrote %d outcomes and %d summaries, want one each", unknown, summaries)
	}
}

func TestEmptyStartupDoesNotClearFullStorage(t *testing.T) {
	t.Parallel()
	a, release := heldAudit(t)
	if !a.moveHealth(healthWriting, healthFull) {
		t.Fatal("could not enter the full-storage state")
	}
	a.retryStartup()
	if !a.Failed() {
		t.Error("empty startup work cleared the storage failure")
	}
	release()
}

func TestUncleanStopMarksUnknownOutcomes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	now := time.Now().UTC()
	event := func(kind, id string, at time.Time) Event {
		return Event{Kind: kind, RequestID: id, Time: at, Operation: "read"}
	}
	// a: admitted and forwarded; b: admitted only; c: admitted then refused
	// at AUDIT; d: admitted only, but long before the window.
	seedEvents(t, path, event(RequestAdmitted, "d", now.Add(-time.Hour)), event(RequestAdmitted, "a", now), event(RequestForwarded, "a", now),
		event(RequestAdmitted, "b", now), event(RequestAdmitted, "c", now), event(RequestRejected, "c", now))
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 2, Append: true, OutcomeWindow: time.Minute})
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	var unknown []string
	reconciled, closed := 0, false
	for _, e := range records(t, path) {
		switch e.Kind {
		case "request.outcome_unknown":
			unknown = append(unknown, e.RequestID)
		case "audit.reconciled":
			reconciled++
			if e.Counts["outcome_unknown"] != 1 {
				t.Fatalf("reconciled counts %v", e.Counts)
			}
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	closed = strings.Contains(string(data), `"kind":"audit.closed"`)
	if len(unknown) != 1 || unknown[0] != "b" || reconciled != 1 || !closed {
		t.Fatalf("unknown %v, reconciled %d, closed %v", unknown, reconciled, closed)
	}
	// The clean stop above ended with audit.closed: a second start adds no
	// reconciliation.
	again := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 2, Append: true, OutcomeWindow: time.Minute})
	if err := again.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, e := range records(t, path) {
		if e.Kind == "audit.reconciled" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("%d reconciliations after a clean stop", count)
	}
}

// A clean-stopped active file ending in audit.closed (and its audit.chain)
// skips decoding the whole file at startup.
func TestCleanStopSkipsFullDecode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := filepath.Join(dir, "seed.log")
	a := OpenAudit(seed, Settings{MaxBytes: 1 << 20, MaxFiles: 4, Append: true})
	for range 4 {
		if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "r1", Operation: "orders.list", API: "orders", Subject: "cust-001", Method: "GET", Path: "/orders/items", ClientAddress: "203.0.113.9"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(seed)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	var block []byte
	for _, l := range lines {
		block = append(append(block, l...), '\n')
	}
	path := filepath.Join(dir, "audit.log")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	for size < 4<<20 {
		n, err := out.Write(block)
		if err != nil {
			out.Close()
			t.Fatal(err)
		}
		size += int64(n)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	counted := &countedReader{ReaderAt: file}
	pending, _, closed, err := unfinished(counted, path, size, time.Minute, nil)
	if err != nil || !closed || len(pending) != 0 {
		t.Fatalf("unfinished: pending %d closed %v err %v", len(pending), closed, err)
	}
	if counted.bytes > 2*MaxRecordBytes {
		t.Fatalf("a clean stop read %d bytes of a %d MiB file, want at most %d", counted.bytes, size>>20, 2*MaxRecordBytes)
	}
}

// countedReader counts the bytes read from a file.
type countedReader struct {
	io.ReaderAt
	bytes int64
}

func (r *countedReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	r.bytes += int64(n)
	return n, err
}
