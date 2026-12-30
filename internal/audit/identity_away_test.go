// An archive folder that goes away between two steps of the archiver: nothing in
// the other folder is evicted, and the operator is told once.

package audit

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestEvictionNeedsTheOwnArchive(t *testing.T) {
	t.Parallel()
	s, path, _ := archivedLog(t)
	a := OpenAudit(path, s)
	closeLog(t, a)
	a.archive.halt(t.Context())
	a.archive.ctx = t.Context()
	f := stored(t, path, s.Archive, s.Archive)[0]
	evictions := func() (n int) {
		for _, e := range logRecords(t, path, s.Archive) {
			if e.Kind == KindEvicted {
				n++
			}
		}
		return n
	}
	before := evictions()
	if err := os.WriteFile(filepath.Join(s.Archive, identityFile), []byte(NewRequestID()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.archive.evict(securitylog.Eviction{File: f, Reason: evictArchive}); !errors.Is(err, securitylog.ErrAway) {
		t.Errorf("evicting: %v, want %v", err, securitylog.ErrAway)
	}
	if !fileExists(f.Path()) || evictions() != before {
		t.Errorf("file kept %t, %d eviction records after %d; want it kept and no new record", fileExists(f.Path()), evictions(), before)
	}
}

func TestArchiveCauseIsLoggedOncePerChange(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&output, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	r := &archiver{}
	r.usable.Store(true)
	full := errors.New("no space")
	for i, step := range []struct {
		err  error
		told bool
	}{{full, true}, {full, false}, {securitylog.ErrAway, true}, {securitylog.ErrAway, false}, {full, true}, {nil, true}, {nil, false}} {
		output.Reset()
		r.note(step.err)
		Flush(time.Minute)
		if told := strings.Contains(output.String(), "archive folder"); told != step.told {
			t.Errorf("step %d (%v): logged %t, want %t", i, step.err, told, step.told)
		}
	}
}
