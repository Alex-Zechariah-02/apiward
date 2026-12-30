// The record that names a replaced file starts the file that takes its place.

package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// failed is a log whose synced record is in a file that failed after it. The test
// alone replaces that file.
func failed(t *testing.T) (a *AuditLog, end int64) {
	t.Helper()
	a = recoveryLog(t)
	a.boot = NewRequestID()[:16]
	end = recoverySeed(t, a)
	failFile(t, a)
	return a, end
}

func failFile(t *testing.T, a *AuditLog) {
	t.Helper()
	a.replaced = time.Now()
	if err := a.failWrite(syscall.EIO, reasonSync); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
}

func kinds(events []Event) []string {
	var all []string
	for _, e := range events {
		all = append(all, e.Kind)
	}
	return all
}

func TestReplacementStartsWithItsBoundary(t *testing.T) {
	t.Parallel()
	signer, keys := testCheckpointKeys(t)
	a := recoveryLog(t)
	a.boot, a.signer = NewRequestID()[:16], signer
	recoverySeed(t, a)
	signed, _ := a.checkpoint(a.head)
	if err := a.writeBatch([]*auditEntry{{event: signed}}, internalBatch); err != nil {
		t.Fatal(err)
	}
	end := a.size
	failFile(t, a)
	a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, ""), recoveryEntry(a, RequestUnknown, "")}
	a.lost.Store(2)
	a.replace()
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch); err != nil {
		t.Fatal(err)
	}
	got, chain := allRecords(t, a.path), "audit.chain"
	want := []string{KindRecovered, KindCheckpoint, chain, RequestUnknown, RequestUnknown, chain, KindLoss, RequestAdmitted, chain}
	if !slices.Equal(kinds(got), want) {
		t.Fatalf("the replacement holds %v, want %v", kinds(got), want)
	}
	files := rotated(t, a.path)
	if first := got[0]; first.File != filepath.Base(files[0]) || first.Offset != end || first.Reason != reasonSync {
		t.Errorf("the first record names %q at %d (%s), want %q at %d", first.File, first.Offset, first.Reason, filepath.Base(files[0]), end)
	}
	if zero := hex.EncodeToString(make([]byte, sha256.Size)); got[1].Digest != zero {
		t.Errorf("the checkpoint signs %s, want the head of a new run", got[1].Digest)
	}
	if report, err := VerifyChain(append(files, a.path), keys); err != nil || !report.Valid() {
		t.Errorf("chain over both files: %+v (%v)", report, err)
	}
}

func TestBoundaryNamesTheOldestFirst(t *testing.T) {
	t.Parallel()
	for name, later := range map[string]int{"one batch": 2, "several batches": 2 * BatchSize} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, _ := failed(t)
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
			var want []string
			for i := range later {
				file := fmt.Sprintf("audit-2026-12-28T00-%02d-%02d.000.log", i/60, i%60)
				a.later = append(a.later, Doubt{file, reasonSync, 1})
				want = append(want, file)
			}
			a.replace()
			want = append([]string{filepath.Base(rotated(t, a.path)[0])}, want...)
			var got []string
			for _, e := range records(t, a.path) {
				if e.Kind != KindRecovered {
					break
				}
				got = append(got, e.File)
			}
			if !slices.Equal(got, want) || a.Failed() || a.later != nil {
				t.Errorf("the replacement starts with the names %v, want %v; unavailable %v", got, want, a.Failed())
			}
		})
	}
}

// Space can run out for the replacement at each step up to its first record.
func TestEvictionWritesTheBoundaryFirst(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		reason string
		fail   func(*testing.T) (*AuditLog, int64)
	}{
		"no space for the file": {reasonSync, failed},
		"no space for its first record": {reasonSync, func(t *testing.T) (*AuditLog, int64) {
			a, end := failed(t)
			if err := a.reopen(); err != nil || !a.markSpace() {
				t.Fatalf("the replacement is not open and out of space: %v", err)
			}
			return a, end
		}},
		"no space for the file after a rotation": {reasonRotation, func(t *testing.T) (*AuditLog, int64) {
			a := recoveryLog(t)
			end := recoverySeed(t, a)
			a.replaced = time.Now()
			a.opener = func(name string, _ int, _ os.FileMode) (*os.File, error) {
				return nil, &os.PathError{Op: "open", Path: name, Err: diskFullError()}
			}
			if err := a.failWrite(a.rotate(), reasonRotation); !errors.Is(err, errDown) {
				t.Fatal(err)
			}
			a.opener = os.OpenFile
			return a, end
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, end := tc.fail(t)
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
			a.lost.Store(2)
			if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
				t.Fatal(err)
			}
			got := records(t, a.path)
			if want := []string{KindRecovered, KindEvicted}; !slices.Equal(kinds(got), want) {
				t.Fatalf("the replacement holds %v, want %v", kinds(got), want)
			}
			if first, file := got[0], filepath.Base(rotated(t, a.path)[0]); first.File != file || first.Offset != end || first.Reason != tc.reason {
				t.Errorf("the first record names %q at %d (%s), want %q at %d (%s)", first.File, first.Offset, first.Reason, file, end, tc.reason)
			}
			if !a.Failed() || a.Lost() != 2 || len(a.startup) != 1 {
				t.Errorf("after the eviction: unavailable %v, %d lost, %d owed; want true, 2 and 1", a.Failed(), a.Lost(), len(a.startup))
			}
			a.retrySpace()
			got = records(t, a.path)
			if want := []string{KindRecovered, KindEvicted, RequestUnknown, KindLoss, KindRecovered}; a.Failed() || !slices.Equal(kinds(got), want) || got[4].Reason != reasonSpace {
				t.Errorf("after the retry: unavailable %v, records %v, want %v", a.Failed(), kinds(got), want)
			}
		})
	}
}

// Once its first record is saved, a replacement that fails is itself the file in doubt.
func TestFailedEvictionNamesTheReplacement(t *testing.T) {
	t.Parallel()
	a, _ := failed(t)
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatal(err)
	}
	end := a.size
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	read, err := os.Open(a.path)
	if err != nil {
		t.Fatal(err)
	}
	a.file = read
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "newer.log")); !errors.Is(err, errDown) {
		t.Fatalf("an eviction record in a read-only file: %v, want %v", err, errDown)
	}
	a.replace()
	files := rotated(t, a.path)
	if len(files) != 2 {
		t.Fatalf("%d files set aside, want the first file and its replacement", len(files))
	}
	got := records(t, a.path)
	if len(got) != 1 || got[0].File != filepath.Base(files[1]) || got[0].Offset != end {
		t.Errorf("the second replacement holds %+v, want one record of %s at %d", got, filepath.Base(files[1]), end)
	}
}

// A new file whose first write failed holds nothing in doubt: its replacement names
// the older file with a marker, as the new file would have.
func TestEmptyReplacedFileKeepsTheMarker(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	const older = "audit-2026-12-28T00-00-00.000.log"
	a.marker, a.fresh = older, true
	failFile(t, a)
	a.replace()
	got := records(t, a.path)
	if want := []string{KindRotated, KindRecovered}; !slices.Equal(kinds(got), want) || got[0].File != older || got[1].File != "" {
		t.Errorf("the replacement holds %+v, want the marker of %s and a recovery without a file", got, older)
	}
}

// The repair of a file that is gone has no place in the file that replaces it.
func TestReplacementOfALostTornFileHoldsNoRepair(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	recoverySeed(t, a)
	a.repair = recoveryEntry(a, KindRecovered, filepath.Base(a.path))
	if err := errors.Join(a.file.Close(), os.Remove(a.path)); err != nil {
		t.Fatal(err)
	}
	failFile(t, a)
	a.replace()
	got := records(t, a.path)
	if data := readBytes(t, a.path); len(got) != 1 || got[0].Reason != reasonSync || data[0] != '{' {
		t.Errorf("the replacement holds %q, want the record of the replaced file alone", data)
	}
}

// Each reader takes the name of the older file from the first record of its replacement.
func TestReplacementNamesItsPredecessor(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.boot = NewRequestID()[:16]
	a.lister = listEnds
	recoverySeed(t, a)
	if err := a.rotate(); err != nil {
		t.Fatal(err)
	}
	recoverySeed(t, a)
	if err := a.failWrite(syscall.EIO, reasonSync); !errors.Is(err, errDown) || a.Failed() {
		t.Fatalf("the replacement failed: %v", err)
	}
	files := rotated(t, a.path)
	if len(files) != 2 {
		t.Fatalf("%d older files, want 2", len(files))
	}
	trace := func(want Trace) {
		t.Helper()
		traces, err := a.FindTransitions(t.Context(), map[string]TransitionMatch{"x": {Kind: TransitionRejected}})
		if err != nil || traces["x"] != want {
			t.Errorf("trace of an event that no file holds: %d (%v), want %d", traces["x"], err, want)
		}
	}
	trace(TraceAbsent)
	if err := os.Remove(files[1]); err != nil {
		t.Fatal(err)
	}
	trace(TraceUnknown)
	gone := filepath.Base(files[1])
	if report, err := VerifyChain([]string{files[0], a.path}, nil); err != nil || !slices.Equal(report.Missing, []string{gone}) {
		t.Errorf("the verification misses %v (%v), want %s", report.Missing, err, gone)
	}
	next := &AuditLog{path: a.path}
	f, ok := securitylog.Parse(gone, a.path)
	if err := next.rise(nil); err != nil || !ok || !next.lastName.Equal(f.Rotated) {
		t.Errorf("the next names follow %v (%v), want those after %s", next.lastName, err, gone)
	}
}

func TestFileBefore(t *testing.T) {
	t.Parallel()
	const older = "audit-2026-12-28T00-00-00.000.log"
	for name, tc := range map[string]struct{ kind, reason, file, want string }{
		"rotation":              {KindRotated, "", older, older},
		"failed sync":           {KindRecovered, reasonSync, older, older},
		"failed rotation":       {KindRecovered, reasonRotation, older, older},
		"numbered name":         {KindRecovered, reasonSync, "audit.log.2", "audit.log.2"},
		"active file":           {KindRecovered, reasonSync, "audit.log", ""},
		"no file":               {KindRecovered, reasonRotation, "", ""},
		"cut line of this file": {KindRecovered, "", older, ""},
		"returned space":        {KindRecovered, reasonSpace, older, ""},
		"another kind":          {KindEvicted, reasonSync, older, ""},
	} {
		if got := FileBefore(tc.kind, tc.reason, tc.file); got != tc.want {
			t.Errorf("%s: the file before is %q, want %q", name, got, tc.want)
		}
	}
}
