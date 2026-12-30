//go:build faultinject

// A replacement that fails after it saved a part of the startup records.

package audit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestFailedReplacementIsNamedToo(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	a.boot = NewRequestID()[:16]
	end := recoverySeed(t, a)
	for i := range BatchSize + 1 {
		entry := recoveryEntry(a, RequestUnknown, "")
		entry.event.RequestID = fmt.Sprint("r", i)
		a.startup = append(a.startup, entry)
	}
	a.replaced = time.Now() // the test replaces the file
	fail := func(failing bool) {
		t.Helper()
		if t.Setenv("GATEWAY_FAULT", map[bool]string{true: "audit-sync"}[failing]); failing {
			if err := a.flushStartup(startupBatch); !errors.Is(err, errDown) {
				t.Fatalf("startup records on a failing disk: %v", err)
			}
		}
	}
	fail(true)
	fail(false)
	if err := errors.Join(a.reopen(), a.writeBatch(a.startup[:BatchSize], startupBatch)); err != nil {
		t.Fatal(err)
	}
	second := a.size
	fail(true)
	fail(false)
	a.replace()
	if a.currentHealth() != healthWriting || a.later != nil {
		t.Fatalf("health %d, still in doubt %v", a.currentHealth(), a.later)
	}
	files := append(rotated(t, a.path), a.path)
	var named []Doubt
	for _, e := range records(t, a.path) {
		if e.Kind == KindRecovered {
			named = append(named, Doubt{e.File, e.Reason, e.Offset})
		}
	}
	if want := []Doubt{{filepath.Base(files[0]), reasonSync, end}, {filepath.Base(files[1]), reasonSync, second}}; !slices.Equal(named, want) {
		t.Errorf("recovery records name %v, want %v", named, want)
	}
	known, found := NewExclusions(a.path), map[string]int{}
	for _, path := range slices.Backward(files) {
		if _, err := known.Startup(bytes.NewReader(readBytes(t, path)), filepath.Base(path)); err != nil {
			t.Fatal(err)
		}
		for r := NewBatchReader(bytes.NewReader(readBytes(t, path)), filepath.Base(path), Link{}, known); ; {
			b, err := r.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			for i := range b.Lines {
				if b.State != BatchExcluded && b.Lines[i].Kind == RequestUnknown {
					found[b.Lines[i].RequestID]++
				}
			}
		}
	}
	for i := range BatchSize + 1 {
		if id := fmt.Sprint("r", i); found[id] != 1 {
			t.Errorf("%s has %d unknown outcomes, want 1", id, found[id])
		}
	}
}

// A stop writes no owed record into a replacement whose first record was not saved.
func TestStopKeepsOwedRecordsOutOfAnUnnamedReplacement(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a, _ := failed(t)
	a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
	t.Setenv("GATEWAY_FAULT", "audit-sync")
	if err := a.settleOwed(); !errors.Is(err, errDown) {
		t.Errorf("a stop on a failing disk: %v, want %v", err, errDown)
	}
	if data := readBytes(t, a.path); bytes.Contains(data, []byte(RequestUnknown)) || len(a.startup) != 1 {
		t.Errorf("the replacement holds %q with %d records still owed, want none of them written", data, len(a.startup))
	}
}

// Until the record is saved, a snapshot names the file.
func TestSnapshotNamesTheFailedFile(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	path := filepath.Join(t.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Log(err)
		}
	})
	if err := a.Commit(t.Context(), Event{Kind: RequestRejected, RequestID: "a"}); err != nil {
		t.Fatal(err)
	}
	end := a.snapshot().active
	t.Setenv("GATEWAY_FAULT", "audit-sync")
	if err := a.Commit(t.Context(), Event{Kind: RequestRejected, RequestID: "b"}); err == nil {
		t.Fatal("a record was saved on a failing disk")
	}
	err := a.Snapshot(t.Context(), func(s Snapshot) error {
		if want := []Doubt{{s.Files[0].Name, reasonSync, end}}; !slices.Equal(s.Doubts, want) {
			t.Errorf("in doubt: %v, want %v", s.Doubts, want)
		}
		return s.Active.Close()
	})
	if err != nil {
		t.Error(err)
	}
	t.Setenv("GATEWAY_FAULT", "")
	waitFor(t, time.Now().Add(10*time.Second), "recovery", func() bool { return a.Recoveries() == 1 })
	if left := a.snapshot().doubts; left != nil {
		t.Errorf("after the recovery record: %v", left)
	}
}

// A lookup sees the refused event of a file that no recovery record names yet, here
// since the disk has no space for one.
func TestLookupLeavesOutARefusedEvent(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	a.lister = listEnds
	recoverySeed(t, a)
	a.replaced = time.Now() // the test replaces the file
	entry := recoveryEntry(a, TransitionRejected, "")
	entry.event.Transition = "x"
	t.Setenv("GATEWAY_FAULT", "audit-sync")
	if err := a.writeBatch([]*auditEntry{entry}, internalBatch); !errors.Is(err, errDown) {
		t.Fatalf("the event on a failing disk: %v", err)
	}
	t.Setenv("GATEWAY_FAULT", "")
	if err := a.reopen(); err != nil {
		t.Fatal(err)
	}
	if !a.markSpace() {
		t.Fatal("the log does not take the full disk")
	}
	traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected}})
	if err != nil || traces["x"] == TraceFound {
		t.Fatalf("trace of the refused event: %d, %v", traces["x"], err)
	}
}

// More files in doubt than one batch can name still end in records that a reader takes.
func TestManyFailedFilesAreNamed(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	recoverySeed(t, a)
	a.replaced = time.Now() // the test replaces the file
	t.Setenv("GATEWAY_FAULT", "audit-sync")
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch); !errors.Is(err, errDown) {
		t.Fatalf("a record on a failing disk: %v", err)
	}
	t.Setenv("GATEWAY_FAULT", "")
	for i := range 2 * BatchSize {
		a.later = append(a.later, Doubt{fmt.Sprintf("audit-2026-12-28T00-%02d-%02d.000.log", i/60, i%60), reasonSync, 1})
	}
	a.replace()
	if a.currentHealth() != healthWriting || a.later != nil {
		t.Fatalf("health %d, still in doubt %d files", a.currentHealth(), len(a.later))
	}
	known := NewExclusions(a.path)
	if _, err := known.Startup(bytes.NewReader(readBytes(t, a.path)), filepath.Base(a.path)); err != nil {
		t.Fatal(err)
	}
	if want := 2*BatchSize + 1; len(known.spans) != want {
		t.Errorf("a reader knows %d of the %d files", len(known.spans), want)
	}
}
