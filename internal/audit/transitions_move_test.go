// Transition lookups beside the archiver, which moves files between the
// listing and the read.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// steppedContext runs step at one of the lookup's cancellation checks: the
// lookup makes one before each line it reads and one at each file's end.
type steppedContext struct {
	context.Context
	left int
	step func()
}

func (c *steppedContext) Err() error {
	if c.left--; c.left == 0 {
		c.step()
	}
	return c.Context.Err()
}

// The archiver moves the file that holds the record while the lookup reads a
// newer one.
func TestTransitionFoundInAMovedFile(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, WhenFull: FullEvict, Append: true})
	closeLog(t, a)
	if commitN(a, 1) != 1 {
		t.Fatal("a commit was refused")
	}
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	now := time.Now()
	older, newer := securitylog.RotatedName(path, now.Add(-2*time.Second)), securitylog.RotatedName(path, now.Add(-time.Second))
	for name, line := range map[string]string{
		older: `{"event_id":"1","time":"2026-11-20T01:00:00Z","kind":"cpa.confirmed","transition":"moved"}`,
		newer: `{"event_id":"2","time":"2026-11-20T01:00:01Z","kind":"request.admitted"}`,
	} {
		if err := os.WriteFile(name, []byte(line+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	active := len(allLines(t, path)) + 1
	moved := make(chan error, 1)
	ctx := &steppedContext{Context: t.Context(), left: active + 1, step: func() {
		go func() { moved <- a.archive.archive(stored(t, path, archive, filepath.Dir(path))[0]) }()
		select {
		case err := <-moved:
			moved <- err
		case <-time.After(removalWait):
		}
	}}
	found, err := a.FindTransitions(ctx, map[string]TransitionMatch{"moved": {Kind: "cpa.confirmed"}})
	if err != nil || found["moved"] != TraceFound {
		t.Fatalf("found %v (%v), want the record of the moved file", found, err)
	}
	if ctx.left > 0 {
		t.Fatal("the lookup ended before the file could move")
	}
	if err := <-moved; err != nil {
		t.Fatal(err)
	}
	// A file that somebody holds when the archiver asks for it moves in a later pass.
	waitFor(t, time.Now().Add(20*time.Second), "the file to move after the lookup", func() bool {
		if fileExists(filepath.Join(archive, filepath.Base(older)+securitylog.PackedSuffix)) {
			return true
		}
		if err := a.archive.archive(stored(t, path, archive, filepath.Dir(path))[0]); err != nil {
			t.Fatal(err)
		}
		return false
	})
}

// The writer rotates the active file while the lookup reads it, and the log
// goes on.
func TestRotationDuringLookup(t *testing.T) {
	t.Parallel()
	a, _, _ := archiving(t, Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true})
	closeLog(t, a)
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	if err := a.Commit(t.Context(), Event{Kind: TransitionIntent, Transition: "active"}); err != nil {
		t.Fatal(err)
	}
	var rotated error
	ctx := &steppedContext{Context: t.Context(), left: 1, step: func() { rotated = commitRotation(t.Context(), a) }}
	found, err := a.FindTransitions(ctx, map[string]TransitionMatch{"active": {Kind: TransitionIntent}})
	if err != nil || found["active"] != TraceFound {
		t.Errorf("found %v (%v), want the record of the rotated file", found, err)
	}
	if rotated != nil || a.Failed() {
		t.Errorf("rotation during a lookup: %v, log failed %t", rotated, a.Failed())
	}
}

func allLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for line := range strings.Lines(string(Content(data))) {
		lines = append(lines, line)
	}
	return lines
}
