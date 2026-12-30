// Startup retries keep admission closed while durable recovery lacks space.

package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestFullStartupRetryKeepsFailure(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	seed, err := json.Marshal(Event{Schema: 8, Time: time.Now().UTC(), Kind: "request.admitted", RequestID: NewRequestID()})
	if err != nil {
		t.Fatal(err)
	}
	seed = append(seed, '\n')
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	// The constructor owns recovery until the writer starts; exercise that phase.
	a := newLog(path, Settings{MaxBytes: int64(len(seed)), MaxFiles: 1, OutcomeWindow: time.Minute, Append: true})
	incomplete, err := a.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := a.file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := a.reconcile(incomplete, nil); !errors.Is(err, errStorageFull) {
		t.Fatalf("recovery in a full folder: %v", err)
	}
	if !a.Failed() {
		t.Fatal("full startup did not refuse admission")
	}
	a.retryStartup()
	if !a.Failed() {
		t.Fatal("failed startup retry reopened admission before recovery was durable")
	}
	if lost := a.Losses(); lost != 0 {
		t.Errorf("retained recovery counted %d lost records", lost)
	}
}

func TestSpaceRecoveryWritesStartupBeforeRecovery(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"space", "replacement"} {
		t.Run(name, func(t *testing.T) {
			a := recoveryLog(t)
			a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
			recoverSpace(t, a, name)
			want := map[string][]string{
				"space":       {RequestUnknown, KindRecovered},
				"replacement": {KindRecovered, RequestUnknown},
			}[name]
			var got []string
			for _, e := range records(t, a.path) {
				got = append(got, e.Kind)
			}
			if !slices.Equal(got, want) || a.Failed() {
				t.Fatalf("recovery records = %v, unavailable = %v, want %v then admission", got, a.Failed(), want)
			}
		})
	}
}

func TestSpaceRecoveryKeepsAdmissionsClosedOnStartupFailure(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"space", "replacement"} {
		t.Run(name, func(t *testing.T) {
			a := recoveryLog(t)
			a.maxBytes = 1
			a.maxFiles = 1
			for range BatchSize + 1 {
				a.startup = append(a.startup, recoveryEntry(a, RequestUnknown, ""))
			}
			recoverSpace(t, a, name)
			// A full folder closes admission either way. The record of a replacement comes
			// first and takes the room of its file; records that show the space is back
			// may pass the bound of theirs.
			replaced, left := int64(0), 0
			if name == "replacement" {
				replaced, left = 1, BatchSize+1
			}
			if a.currentHealth() != healthFull || a.Recoveries() != replaced || len(a.startup) != left {
				t.Errorf("after startup failure: health = %d (want %d), recoveries = %d (want %d), startup remaining = %d (want %d)",
					a.currentHealth(), healthFull, a.Recoveries(), replaced, len(a.startup), left)
			}
			count := 0
			for _, e := range records(t, a.path) {
				if e.Kind == KindRecovered {
					count++
				}
			}
			if count != 1 {
				t.Errorf("%d recovery records, want 1", count)
			}
		})
	}
}

// A replacement without room for the owed records is a full log: it keeps its file
// and goes on once there is room.
func TestFullReplacementKeepsItsFile(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	a.maxBytes, a.maxFiles = 1, 1
	a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, "")}
	recoverSpace(t, a, "replacement")
	a.retryHealth()
	if files := rotated(t, a.path); len(files) != 0 || a.currentHealth() != healthFull {
		t.Fatalf("a retry in a full folder left health %d and the files %v, want %d and none", a.currentHealth(), files, healthFull)
	}
	a.maxFiles = 3
	a.retryHealth()
	if a.Failed() || len(a.startup) != 0 {
		t.Errorf("with room again: health %d, %d records owed", a.currentHealth(), len(a.startup))
	}
	for _, path := range append(rotated(t, a.path), a.path) {
		for _, e := range records(t, path) {
			if e.Reason == reasonSpace {
				t.Error("a full folder was recorded as a full disk")
			}
		}
	}
}

func recoverSpace(t *testing.T, a *AuditLog, name string) {
	t.Helper()
	if name == "space" {
		if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
			t.Fatal(err)
		}
		a.retrySpace()
		return
	}
	a.fresh = true
	a.replaced = time.Now()
	if err := a.failWrite(syscall.EIO, "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	a.replace()
}

// A torn file that is replaced before its repair is written keeps its bytes,
// and the repair names it under its rotated name.
func TestReplacedTornFileIsNamedByItsRepair(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	admitted := `{"kind":"request.admitted"}` + "\n"
	seed := []byte(admitted + `{"kind":"request.for`)
	if err := os.WriteFile(path, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	a := newLog(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	offset, err := a.open()
	if err != nil || offset != int64(len(admitted)) {
		t.Fatalf("torn record offset %d (%v), want %d", offset, err, len(admitted))
	}
	readOnly, err := os.Open(path)
	if err := errors.Join(err, a.file.Close()); err != nil {
		t.Fatal(err)
	}
	a.file = readOnly // the repair's write fails, so the file is replaced
	t.Cleanup(func() {
		if err := a.file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := a.reconcile(offset, nil); err != nil && !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	if a.Failed() {
		t.Fatal("the replacement did not resume writing")
	}
	files := rotated(t, path)
	if len(files) != 1 {
		t.Fatalf("%d rotated files, want the torn one", len(files))
	}
	if data, err := os.ReadFile(files[0]); err != nil || string(data) != string(seed) {
		t.Errorf("the torn file holds %q (%v), want %q", data, err, seed)
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || data[0] != '{' {
		t.Fatalf("the new file starts with %.20q (%v), want a record", data, err)
	}
	got := records(t, path)
	name := filepath.Base(files[0])
	if len(got) < 2 || got[0].Kind != KindRecovered || got[0].File != name || got[0].Offset != int64(len(seed)) || got[0].Reason != reasonSync ||
		got[1].Kind != KindRecovered || got[1].File != name || got[1].Offset != offset || got[1].Reason != "" {
		t.Errorf("the new file starts with %+v, want its replacement and the repair of %s at %d", got, name, offset)
	}
	if report, err := VerifyChain([]string{files[0], path}, nil); err != nil || !report.Valid() {
		t.Errorf("chain over both files: %+v (%v)", report, err)
	}
}
