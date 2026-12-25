// A FIFO swapped in at a checked path: opening it returns at once instead
// of waiting for a writer, so OpenRegular can refuse it (Unix only).

//go:build unix

package filecheck

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpenReadDoesNotWaitForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		file, err := os.OpenFile(path, readFlags, 0)
		if err == nil {
			err = file.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		// A writer releases the blocked open so the goroutine ends.
		writer, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err == nil {
			writer.Close()
		}
		<-done
		t.Fatal("opening a FIFO waited for a writer")
	}
}
