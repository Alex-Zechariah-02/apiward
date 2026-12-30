// A new active file that was made while its metadata could not be read: the log keeps the
// handle, the only proof that the file at the path is its own.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// unread is an opener whose new files give no metadata, because their handles are closed.
func unread(name string, flag int, perm os.FileMode) (*os.File, error) {
	file, err := os.OpenFile(name, flag, perm)
	if err != nil || flag&os.O_EXCL == 0 {
		return file, err
	}
	return file, file.Close()
}

func TestUnreadFileIsTakenLater(t *testing.T) {
	t.Parallel()
	for name, fail := range map[string]func(*AuditLog) error{
		"rotation": func(a *AuditLog) error {
			a.maxBytes = 1
			return a.write([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, countedBatch)
		},
		"replacement": func(a *AuditLog) error { return a.failWrite(syscall.EIO, reasonSync) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := unrun(t)
			recoverySeed(t, a)
			a.opener = unread
			if err := fail(a); !errors.Is(err, errDown) {
				t.Fatalf("a new file without metadata: %v, want %v", err, errDown)
			}
			a.retryHealth()
			if a.currentHealth() != healthDown || a.created == nil {
				t.Fatalf("state %d while the metadata cannot be read, want %d and the file kept", a.currentHealth(), healthDown)
			}
			made, err := os.OpenFile(a.path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			want, err := made.Stat()
			if err != nil {
				t.Fatal(err)
			}
			a.created, a.opener = made, os.OpenFile
			a.retryHealth()
			if a.currentHealth() != healthWriting || a.created != nil {
				t.Fatalf("state %d once the metadata can be read, want %d", a.currentHealth(), healthWriting)
			}
			if got, err := os.Stat(a.path); err != nil || !os.SameFile(got, want) {
				t.Errorf("the log goes on in another file than the one that it made (%v)", err)
			}
			files := rotated(t, a.path)
			if got := records(t, a.path); len(files) != 1 || len(got) == 0 || got[0].Kind != KindRecovered || got[0].File != filepath.Base(files[0]) {
				t.Errorf("the new file starts with %+v after %v, want the record that names the file before it", got, files)
			}
		})
	}
}

// Another program can take the path meanwhile: its file stays, and the log goes on once
// that file is gone.
func TestUnreadFileYieldsToAForeignOne(t *testing.T) {
	t.Parallel()
	a := unrun(t)
	recoverySeed(t, a)
	a.opener = unread
	if err := a.failWrite(syscall.EIO, reasonSync); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	const foreign = "a line of another program\n"
	away, err := os.Create(filepath.Join(filepath.Dir(a.path), "away"))
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(a.path), os.WriteFile(a.path, []byte(foreign), fileMode)); err != nil {
		t.Fatal(err)
	}
	a.created, a.opener = away, os.OpenFile
	for range 2 {
		a.retryHealth()
		if got, err := os.ReadFile(a.path); err != nil || string(got) != foreign || a.currentHealth() != healthDown {
			t.Fatalf("state %d and %q at the path (%v), want the other program's file and a log that waits", a.currentHealth(), got, err)
		}
	}
	if err := os.Remove(a.path); err != nil {
		t.Fatal(err)
	}
	a.retryHealth()
	if a.currentHealth() != healthWriting {
		t.Errorf("state %d with the path free again, want %d", a.currentHealth(), healthWriting)
	}
}

func TestStopClosesAnUnreadFile(t *testing.T) {
	t.Parallel()
	a := openTest(t, filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: 1, MaxFiles: 8}, func(a *AuditLog) { a.opener = unread }, true)
	if err := admit(t, a); err != nil {
		t.Fatal(err)
	}
	a.Record(Event{Kind: RequestRejected})
	// The handle is closed already, so closing it once more tells that the stop did it.
	if err := a.Close(t.Context()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("the stop: %v, want %v", err, os.ErrClosed)
	}
}
