// A file that the log did not open at its active path is never deleted, renamed
// or written, whatever the recovery tried before.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const foreignContent = "foreign-content-must-stay\n"

func TestRetryKeepsForeignActive(t *testing.T) {
	t.Parallel()
	for name, fresh := range map[string]bool{"after an empty file": true, "after a file with records": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			a := OpenAudit(path, Settings{MaxBytes: 64 << 10, MaxFiles: 4, WhenFull: FullRefuse, Append: true})
			t.Cleanup(func() {
				if err := a.Close(context.Background()); err != nil {
					t.Errorf("Close: %v", err)
				}
			})
			if err := a.Commit(t.Context(), Event{Kind: RequestAdmitted, RequestID: "seed"}); err != nil {
				t.Fatal(err)
			}
			a.fresh = fresh
			refused := errors.New("no file handle left")
			a.opener = func(name string, _ int, perm os.FileMode) (*os.File, error) {
				return nil, errors.Join(refused, os.WriteFile(name, []byte(foreignContent), perm))
			}
			if err := a.reopen(); !errors.Is(err, refused) {
				t.Fatalf("first attempt = %v, want the open's error", err)
			}
			a.opener = os.OpenFile
			if err := a.reopen(); err == nil {
				t.Error("the retry took a path that holds a foreign file")
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != foreignContent {
				t.Fatalf("foreign file after the retry = %q, %v", got, err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := a.reopen(); err != nil {
				t.Fatalf("attempt with the path free again: %v", err)
			}
		})
	}
}

func TestRetryReplacesOwnRefusedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, second := filepath.Join(dir, "audit.log"), filepath.Join(dir, "second")
	a := OpenAudit(path, Settings{MaxBytes: 64 << 10, MaxFiles: 4, WhenFull: FullRefuse, Append: true})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	a.opener = func(name string, flag int, perm os.FileMode) (*os.File, error) {
		file, err := os.OpenFile(name, flag, perm)
		return file, errors.Join(err, os.Link(name, second))
	}
	if err := a.reopen(); err == nil {
		t.Fatal("a new file with two links was accepted")
	}
	a.opener = os.OpenFile
	if err := os.Remove(second); err != nil {
		t.Fatal(err)
	}
	if err := a.reopen(); err != nil {
		t.Fatalf("the log's own file blocks its path: %v", err)
	}
}
