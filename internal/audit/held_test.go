// A log that lost its folder or lock while it had work: the batch that it holds, and the
// file that a loss left half cut or half rotated. The owner of the log stands for the
// lock here, so these tests run on each system; held_unix_test.go moves the folder and
// the lock.

package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// unrun is an open log with its lock and without a writer, so the test does the
// writer's steps itself.
func unrun(t *testing.T) *AuditLog {
	t.Helper()
	a := newLog(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
	if err := a.own(nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if a.file != nil {
			if err := a.file.Close(); err != nil {
				t.Error(err)
			}
		}
		if err := a.release(); err != nil {
			t.Error(err)
		}
	})
	if _, err := a.open(); err != nil {
		t.Fatal(err)
	}
	return a
}

func letGo(t *testing.T, a *AuditLog) {
	t.Helper()
	if err := a.owner.Close(); err != nil {
		t.Error(err)
	}
}

func ownAgain(t *testing.T, a *AuditLog) {
	t.Helper()
	owner, err := securitylog.Own(a.path)
	if err != nil {
		t.Fatal(err)
	}
	a.owner = owner
}

// taken is a record that the writer took from the queue of a.
func taken(a *AuditLog, id string) *auditEntry {
	a.accepted.Add(1)
	a.places.Add(1)
	return &auditEntry{event: a.stamp(Event{Kind: RequestRejected, RequestID: id})}
}

func ids(events []Event) []string {
	var all []string
	for _, e := range events {
		all = append(all, e.RequestID)
	}
	return all
}

// The writer uses its slice again for the next batch, and the last attempt of a stop can
// still save both, which are more than one batch may hold.
func TestHeldBatchIsACopy(t *testing.T) {
	t.Parallel()
	a := unrun(t)
	letGo(t, a)
	batch := []*auditEntry{taken(a, "first")}
	want := []string{"first"}
	a.answer(batch, a.write(batch, countedBatch))
	batch = batch[:0]
	for i := range BatchSize {
		want = append(want, fmt.Sprint(i))
		batch = append(batch, taken(a, want[i+1]))
	}
	a.answer(batch, a.write(batch, countedBatch))
	clear(batch)
	a.retryHealth()
	if !a.Failed() {
		t.Error("the log goes on without its lock")
	}
	ownAgain(t, a)
	if err := a.settleOwed(); err != nil {
		t.Error(err)
	}
	if got := ids(records(t, a.path)); !slices.Equal(got, want) {
		t.Errorf("the file holds %v, want %v", got, want)
	}
	if n := a.ChainBatches(); n != 2 {
		t.Errorf("%d batches, want 2", n)
	}
}

// The lock goes between a write that finds no space and the cut of what it left.
func TestCutRollbackIsRepeated(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]bool{"the cut works later": false, "the cut fails": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := unrun(t)
			end := recoverySeed(t, a)
			if _, err := a.file.WriteAt([]byte("partial"), end); err != nil {
				t.Fatal(err)
			}
			letGo(t, a)
			err := a.retry(a.file, diskFullError(), func() error {
				t.Error("wrote again without the lock")
				return nil
			}, func() bool { return false })
			if !a.astray(err) {
				t.Fatalf("a write that lost the lock: %v", err)
			}
			a.answer([]*auditEntry{taken(a, "held")}, err)
			if info, err := os.Stat(a.path); err != nil || info.Size() <= end {
				t.Errorf("the file has %d bytes (%v), want what follows %d left for its next owner", info.Size(), err, end)
			}
			ownAgain(t, a)
			if broken {
				if err := a.file.Close(); err != nil {
					t.Fatal(err)
				}
			}
			a.retryHealth()
			if a.Failed() {
				t.Fatalf("state %d, want a log that writes again", a.currentHealth())
			}
			if broken {
				files := rotated(t, a.path)
				if len(files) != 1 {
					t.Fatalf("the log set %v aside, want its file", files)
				}
				got := records(t, a.path)
				if len(got) != 1 || got[0].Kind != KindRecovered || got[0].File != filepath.Base(files[0]) || got[0].Offset != end {
					t.Errorf("the replacement starts with %+v, want the name and end of the file before it", got)
				}
			} else {
				assertFileSize(t, a, end)
			}
			a.writeHeld()
			got := records(t, a.path)
			if len(got) != 2 || got[1].RequestID != "held" {
				t.Errorf("the log holds %+v, want the held record once, at the end", got)
			}
		})
	}
}

// A rotation had closed the file and not yet renamed it. Its path shows no file while the
// folder is away, which must not end the log's claim on it.
func TestCutRotationKeepsItsFile(t *testing.T) {
	t.Parallel()
	a := unrun(t)
	end := recoverySeed(t, a)
	if err := a.file.Close(); err != nil {
		t.Fatal(err)
	}
	a.file = nil
	letGo(t, a)
	if err := os.Rename(a.path, a.path+".away"); err != nil {
		t.Fatal(err)
	}
	if err := a.cut(errTest); !errors.Is(err, errIdentity) || a.currentHealth() != healthLost {
		t.Errorf("state %d and %v, want %d and the loss", a.currentHealth(), err, healthLost)
	}
	a.retryHealth()
	if err := os.Rename(a.path+".away", a.path); err != nil {
		t.Fatal(err)
	}
	ownAgain(t, a)
	a.retryHealth()
	if a.Failed() {
		t.Fatalf("state %d, want a log that writes again", a.currentHealth())
	}
	files, got := rotated(t, a.path), records(t, a.path)
	if len(files) != 1 || len(got) != 1 || got[0].File != filepath.Base(files[0]) || got[0].Offset != end || got[0].Reason != reasonRotation {
		t.Errorf("the replacement of %v holds %+v, want one record that names it at %d", files, got, end)
	}
}
