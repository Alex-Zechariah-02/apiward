// A snapshot's files: none rotated after its active file, and none removed
// before its reader returns. The writer never waits for the listing.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// rotationWait bounds a rotation that a broken lock order would block forever.
const rotationWait = 10 * time.Second

// removalWait is how long an act that a lock must hold back gets to happen.
const removalWait = 100 * time.Millisecond

func closeLog(t *testing.T, a *AuditLog) {
	t.Helper()
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
}

// commitRotation commits until the active file has rotated.
func commitRotation(ctx context.Context, a *AuditLog) error {
	for {
		if _, _, files, _ := a.Usage(); files > 1 {
			return nil
		}
		if err := a.Commit(ctx, Event{Kind: RequestAdmitted}); err != nil {
			return err
		}
	}
}

// An archive folder that is slow to list, such as a network mount, never holds
// up a rotation. The file that rotated meanwhile is the snapshot's active one,
// so its list leaves that file out.
func TestRotationPassesASlowListing(t *testing.T) {
	t.Parallel()
	a, path, _ := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	listing, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	a.lister = func(ctx context.Context, active string, archive folder) (Listing, error) {
		once.Do(func() {
			close(listing)
			<-release
		})
		return listEnds(ctx, active, archive)
	}
	var files []securitylog.File
	done := make(chan error, 1)
	go func() {
		done <- a.Snapshot(t.Context(), func(s Snapshot) error {
			files = s.Files
			return s.Active.Close()
		})
	}()
	<-listing
	ctx, cancel := context.WithTimeout(t.Context(), rotationWait)
	defer cancel()
	rotated := commitRotation(ctx, a)
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if rotated != nil {
		t.Fatalf("rotation during a listing: %v", rotated)
	}
	if listed := stored(t, path, "", filepath.Dir(path)); len(listed) != 1 || len(files) != 0 {
		t.Errorf("%d rotated files, snapshot names %v; want 1 and none", len(listed), files)
	}
}

func TestSnapshotKeepsItsFiles(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context()) // archive belongs to one goroutine
	a.archive.ctx = t.Context()
	if err := commitRotation(t.Context(), a); err != nil {
		t.Fatal(err)
	}
	rotated := stored(t, path, "", filepath.Dir(path))[0]
	moved := make(chan error, 1)
	err := a.Snapshot(t.Context(), func(s Snapshot) error {
		go func() { moved <- a.archive.archive(rotated) }()
		select {
		case err := <-moved:
			t.Errorf("the archiver moved a file during a snapshot (%v)", err)
			moved <- err
		case <-time.After(removalWait):
		}
		if _, err := os.Stat(rotated.Path()); err != nil {
			t.Errorf("a file went during a snapshot: %v", err)
		}
		return s.Active.Close()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	if live, kept := stored(t, path, "", filepath.Dir(path)), stored(t, path, archive, archive); len(live) != 0 || len(kept) != 1 {
		t.Errorf("after the snapshot: %d files in the log folder, %d archived; want 0 and 1", len(live), len(kept))
	}
}

// A snapshot taken while the writer replaces the active file waits for the new
// one, so it never misses the newest records.
func TestSnapshotWaitsForTheNextFile(t *testing.T) {
	t.Parallel()
	for name, failures := range map[string]int{"rotation": 0, "recovery": 1} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			creating, release := make(chan struct{}), make(chan struct{})
			created := 0 // creations after the start; writer only
			opener := func(path string, flag int, mode os.FileMode) (*os.File, error) {
				if flag&os.O_EXCL == 0 {
					return os.OpenFile(path, flag, mode)
				}
				created++
				if created <= failures {
					return nil, os.ErrPermission
				}
				if created == failures+1 {
					close(creating)
					<-release
				}
				return os.OpenFile(path, flag, mode)
			}
			a := openWith(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true}, opener)
			closeLog(t, a)
			go func() {
				for a.Commit(context.Background(), Event{Kind: RequestAdmitted}) == nil {
					select {
					case <-creating:
						return
					default:
					}
				}
			}()
			<-creating
			opened := make(chan bool, 1)
			failed := make(chan error, 1)
			go func() {
				failed <- a.Snapshot(t.Context(), func(s Snapshot) error {
					opened <- s.Active != nil
					if s.Active == nil {
						return nil
					}
					return s.Active.Close()
				})
			}()
			select {
			case <-opened:
				t.Error("the snapshot did not wait for the active file")
			case <-time.After(removalWait):
			}
			close(release)
			if err := <-failed; err != nil {
				t.Fatal(err)
			}
		})
	}
}
