// A start after a crash during which the archive folder goes: admissions are marked
// unknown only when every file that can hold their outcome was read.

package audit

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// startAway starts a log up to its reconciliation, puts another disk at the
// archive's path, runs the reconciliation and returns the admissions that it marked
// unknown. The live rotated file holds the admission r, the archived one after it an
// outcome of the request answered, and the active file the admission b. before runs
// ahead of the reconciliation and gets the log and the call that brings the archive
// back.
func startAway(t *testing.T, answered string, before func(a *AuditLog, restore func())) (unknown []string) {
	t.Helper()
	first, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	shut(t, first)
	now := time.Now().UTC()
	older, newer := now.Add(-3*time.Second), now.Add(-2*time.Second)
	seedEvents(t, securitylog.RotatedName(path, older), Event{Kind: RequestAdmitted, RequestID: "r", Time: older})
	seedEvents(t, securitylog.RotatedName(filepath.Join(archive, "audit.log"), newer), Event{Kind: RequestForwarded, RequestID: answered, Time: newer})
	seedEvents(t, path, Event{Kind: RequestAdmitted, RequestID: "b", Time: now})
	a := newLog(path, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true, OutcomeWindow: time.Minute})
	incomplete, err := a.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.file.Close(); err != nil {
			t.Error(err)
		}
	})
	files, history, err := startFiles(path, archive)
	if err != nil || len(history) != 2 {
		t.Fatalf("history %v (%v), want two files", history, err)
	}
	before(a, otherDisk(t, archive, files[1:]))
	if err := a.reconcile(incomplete, archiveOf(path, archive), history...); err != nil {
		t.Fatal(err)
	}
	for _, e := range records(t, path) {
		if e.Kind == RequestUnknown {
			unknown = append(unknown, e.RequestID)
		}
	}
	return unknown
}

// The archived file holds the outcome of r, so a start that cannot read it marks b
// alone.
func TestStartStaysOffAnotherDisk(t *testing.T) {
	t.Parallel()
	if unknown := startAway(t, "r", func(*AuditLog, func()) {}); !slices.Equal(unknown, []string{"b"}) {
		t.Errorf("unknown %v, want [b]", unknown)
	}
}

// The archive is back when the start lists its files once more: no outcome of r is in
// any file, and no later start would look for it.
func TestStartReadsTheArchiveOnceMore(t *testing.T) {
	t.Parallel()
	for answered, want := range map[string][]string{"r": {"b"}, "other": {"r", "b"}} {
		back := false
		unknown := startAway(t, answered, func(a *AuditLog, restore func()) {
			relist := a.relist
			a.relist = func(active string, archive *securitylog.Archive, list lister) (Listing, error) {
				back = true
				restore()
				return relist(active, archive, list)
			}
		})
		if !back || !slices.Equal(unknown, want) {
			t.Errorf("outcome of %s archived, archive back %t: unknown %v, want %v", answered, back, unknown, want)
		}
	}
}
