// Recovery ranges, repaired lines and retained logs from earlier writers.
package audit

import (
	"bytes"
	"io"
	"path/filepath"
	"slices"
	"testing"

	logtest "github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestRecoveryRanges(t *testing.T) {
	for _, reason := range []string{"sync_failed", "rotation_failed", "storage_space", "incomplete_batch"} {
		l := logtest.NewLog(9)
		l.Batch(logtest.Admitted("a"))
		span := l.Batch(logtest.Closed())
		f := l.Rotate()
		l.Run(9)
		l.Batch(logtest.Event{Kind: "audit.loss"})
		l.Batch(logtest.Unknown("a"))
		next := l.Rotate()
		event := logtest.Replaced(reason, f.Name, span.Start)
		if reason == "incomplete_batch" {
			l.Run(10)
			event = logtest.Excluded(reason, f.Name, span)
		}
		l.Batch(event)
		x := NewExclusions(logtest.Active)
		more, err := x.Startup(bytes.NewReader(next.Content), next.Name)
		if !more || err != nil {
			t.Fatalf("startup: %v %v", more, err)
		}
		if _, err := x.Startup(bytes.NewReader(l.Content()), logtest.Active); err != nil {
			t.Fatal(err)
		}
		state := BatchExcluded
		if reason == "storage_space" {
			state = BatchWhole
		}
		compareReaders(t, f.Content, f.Name, Link{}, x, BatchWhole, state)
		if len(x.Conflicts()) != 0 {
			t.Fatal(x.Conflicts())
		}
	}
}

func TestRecoveryConflicts(t *testing.T) {
	l := logtest.NewLog(10)
	at := l.Batch(logtest.Closed())
	f := l.Rotate()
	l.Run(10)
	l.Batch(logtest.Excluded(reasonSync, f.Name, at), logtest.Excluded(reasonSync, f.Name, logtest.Span{Start: 1, End: at.End + 1}))
	x := NewExclusions(logtest.Active)
	if _, err := x.Startup(bytes.NewReader(l.Content()), logtest.Active); err != nil {
		t.Fatal(err)
	}
	compareReaders(t, f.Content, f.Name, Link{}, x, BatchExcluded)
	x.Absent(func(string) bool { return false })
	seen := map[string]bool{}
	for _, c := range x.Conflicts() {
		seen[c.Reason] = true
	}
	for _, reason := range []string{conflictOverlap, conflictBoundary, conflictExtent, conflictAbsent} {
		if !seen[reason] {
			t.Errorf("missing %s in %v", reason, seen)
		}
	}
}

func TestRepairedTrailer(t *testing.T) {
	l := logtest.NewLog(9)
	l.Batch(logtest.Closed())
	at := bytes.IndexByte(l.Content(), '\n') + 1
	for cut := at; cut < int(l.Size()); cut++ {
		log := logtest.NewLog(9)
		log.Raw(string(l.Content()[:cut]) + "\n")
		log.Run(9)
		log.Batch(logtest.Event{Kind: KindLoss}, logtest.Torn(logtest.Active, int64(at)))
		checkLog(t, log, BatchIncomplete, BatchWhole)
	}
}

func TestRetainedBatches(t *testing.T) {
	for name, want := range map[string]string{
		"clean": "www", "unclean": "www", "rotation-signed": "wwwwwww", "checkpoint-altered": "wwwwwww", "checkpoint-missing": "wwwwwww",
		"closing-unchained": "wwwi", "recovered-space": "wwwww", "recovered-torn": "wwiwww", "recovered-replaced": "wwwxww", "loss-replaced": "xw", "copies": "wwww", "archive-missing": "wwww", "archive-changed": "wwwwwwww", "evicted": "wwwwwwwwwww",
	} {
		t.Run(name, func(t *testing.T) {
			path := logtest.Open(t, name)
			files, err := RotatedFiles(path, DefaultArchive(path))
			if err != nil {
				t.Fatal(err)
			}
			var all []logtest.File
			for _, f := range files {
				src, err := OpenRecords(f.Path())
				if err != nil {
					t.Fatal(err)
				}
				data, err := io.ReadAll(src)
				if closeErr := src.Close(); err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
				all = append(all, logtest.File{Name: f.Plain(), Content: data})
			}
			all = append(all, logtest.File{Name: filepath.Base(path), Content: readBytes(t, path)})
			x := NewExclusions(path)
			for _, a := range slices.Backward(all) {
				if _, err := x.Startup(bytes.NewReader(a.Content), a.Name); err != nil {
					t.Fatal(err)
				}
			}
			var link Link
			for _, f := range all {
				n := bytes.Count(f.Content, []byte(`"kind":"audit.chain"`))
				if name == "recovered-torn" || name == "closing-unchained" {
					n++
				}
				var states []BatchState
				for _, s := range want[:n] {
					states = append(states, map[rune]BatchState{'w': BatchWhole, 'i': BatchIncomplete, 'x': BatchExcluded}[s])
				}
				want = want[n:]
				link = compareReaders(t, f.Content, f.Name, link, x, states...)
			}
			if want != "" {
				t.Fatal("missing batches", want)
			}
		})
	}
}
