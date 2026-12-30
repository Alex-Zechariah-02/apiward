// A rotation that fails after its rename: the renamed file stays a counted
// rotated file, and the recovery record names it in place of a marker, not the
// active path that no longer holds it.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRotationFailureAfterRenameKeepsTheRotatedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	var armed atomic.Bool
	opener := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if flag&os.O_EXCL != 0 && armed.CompareAndSwap(true, false) {
			return nil, errors.New("injected open failure")
		}
		return os.OpenFile(name, flag, perm)
	}
	a := openWith(path, Settings{MaxBytes: 600, MaxFiles: 8, Append: true}, opener)
	t.Cleanup(func() { a.Close(context.Background()) })
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "first"}); err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	// The second record does not fit: the rotation renames the file, then
	// cannot open the next one, and the writer replaces it at once.
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "second", Path: strings.Repeat("p", 400)}); err == nil {
		t.Fatal("a batch whose rotation failed was acknowledged")
	}
	waitFor(t, time.Now().Add(5*spaceRetry), "the replacement to finish", func() bool { return !a.Failed() })
	_, _, files, _ := a.Usage()
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The oldest rotated file is the renamed one; the replacement's records
	// may fill and rotate the next file before Close ends.
	rotated, err := RotatedFiles(path, "")
	if err != nil || len(rotated) == 0 {
		t.Fatalf("rotated files %v (%v), want the renamed one", rotated, err)
	}
	if files != 2 {
		t.Errorf("files counted %d after the recovery, want the renamed file and the active one", files)
	}
	var later []Event
	for _, f := range rotated[1:] {
		later = append(later, records(t, f.Path())...)
	}
	var marked, recovered bool
	for _, event := range append(later, records(t, path)...) {
		switch event.Kind {
		case "audit.rotated":
			marked = marked || event.File == rotated[0].Name
		case "audit.recovered":
			recovered = event.File == rotated[0].Name && event.Offset == rotated[0].Bytes
			if !recovered {
				t.Errorf("recovery names %s at %d, want %s at %d", event.File, event.Offset, rotated[0].Name, rotated[0].Bytes)
			}
		}
	}
	if marked || !recovered {
		t.Errorf("next file marks the rotated file %v, records its recovery %v; want the recovery alone", marked, recovered)
	}
	next := path
	if len(rotated) > 1 {
		next = rotated[1].Path()
	}
	if first := records(t, next)[0]; first.Kind != KindRecovered || first.File != rotated[0].Name {
		t.Errorf("the next file starts with %s of %q, want the recovery of %s", first.Kind, first.File, rotated[0].Name)
	}
}

func TestRotationFailureCountsTheUnwaitedEventsOfItsBatch(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	entered := make(chan struct{})
	release := make(chan struct{})
	var opens atomic.Int32
	// The first rotation waits until both events are queued, so they share
	// the next batch, whose rotation then fails.
	opener := func(name string, flag int, perm os.FileMode) (*os.File, error) {
		if flag&os.O_EXCL != 0 {
			switch opens.Add(1) {
			case 1:
				close(entered)
				<-release
			case 2:
				return nil, errors.New("injected open failure")
			}
		}
		return os.OpenFile(name, flag, perm)
	}
	a := openWith(path, Settings{MaxBytes: 600, MaxFiles: 8, Append: true}, opener)
	t.Cleanup(func() { a.Close(context.Background()) })
	if err := a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "first"}); err != nil {
		t.Fatal(err)
	}
	a.Record(Event{Kind: "request.admitted", RequestID: "rotates", Path: strings.Repeat("p", 400)})
	<-entered
	a.Record(Event{Kind: RequestRejected, RequestID: "unwaited"})
	refused := make(chan error, 1)
	go func() {
		refused <- a.Commit(context.Background(), Event{Kind: "request.admitted", RequestID: "second", Path: strings.Repeat("p", 400)})
	}()
	waitFor(t, time.Now().Add(5*time.Second), "both events to be queued", func() bool { return len(a.queue) == 2 })
	close(release)
	if err := <-refused; err == nil {
		t.Fatal("a batch whose rotation failed was acknowledged")
	}
	waitFor(t, time.Now().Add(5*spaceRetry), "the replacement to finish", func() bool { return !a.Failed() })
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	rotated, err := RotatedFiles(path, "")
	if err != nil {
		t.Fatal(err)
	}
	var all []Event
	for _, f := range rotated {
		all = append(all, records(t, f.Path())...)
	}
	var recovered []uint64
	for _, event := range append(all, records(t, path)...) {
		if event.Kind == "audit.recovered" {
			recovered = append(recovered, event.Lost)
		}
	}
	if len(recovered) != 1 || recovered[0] != 1 {
		t.Errorf("recovery records lost %v, want one record losing the unwaited event", recovered)
	}
}
