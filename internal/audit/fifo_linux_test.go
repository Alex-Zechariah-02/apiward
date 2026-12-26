// A pipe in the archive at the name of a damaged file: no pass waits for its writer.

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPipeInTheArchiveStopsNoPass(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	files := stored(t, a.path, r.dir, r.live)
	f := &faulty{T: t, log: a, r: r, file: files[0]}
	f.pack()
	quietly(t, f.file.Path(), header)
	pipe := filepath.Join(r.dir, f.file.Name)
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.pass()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("the pass waits for the pipe's writer")
		// A writer lets the pass end.
		writer, err := os.OpenFile(pipe, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
		<-done
	}
	if fileExists(files[1].Path()) || !r.usable.Load() {
		t.Errorf("the next file there %t, the archive usable %t; want it archived, and usable", fileExists(files[1].Path()), r.usable.Load())
	}
}
