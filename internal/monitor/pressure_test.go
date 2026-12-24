// Searches that run while the log evicts for disk pressure: they give up the
// files they have not reached and name where to go on.

package monitor

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// evictWait bounds the wait for one pass of the archiver.
const evictWait = 20 * time.Second

// meddling is a file that acts when the scan first reads it, and reports its
// closing.
type meddling struct {
	audit.LogReader
	read   func()
	closed bool
}

func (m *meddling) ReadAt(p []byte, off int64) (int, error) {
	if m.read != nil {
		m.read()
	}
	return m.LogReader.ReadAt(p, off)
}

func (m *meddling) Close() error {
	m.closed = true
	return m.LogReader.Close()
}

// A released search closes the files after the one it reads at once, finishes
// that file and names the next one, from which a later search goes on.
func TestReleasedSearchStopsBeforeNextFile(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	paths := []string{active, active + ".2", active + ".1"}
	writeAuditFile(t, active+".1", 1, 2, "")
	writeAuditFile(t, active+".2", 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	s, err := snapshotOf(paths...)
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := hold(s, nil, PageScan)
	if err != nil || len(files) != 3 {
		t.Fatalf("held %d files (%v), want 3", len(files), err)
	}
	h := &held{files: files}
	var later []*meddling
	for i := 1; i < len(files); i++ {
		m := &meddling{LogReader: files[i].file}
		files[i].file = m
		later = append(later, m)
	}
	first := &meddling{LogReader: files[0].file}
	first.read = func() {
		h.release()
		if first.closed || !later[0].closed || !later[1].closed {
			t.Errorf("released: closed %t, %t, %t; want only the files not reached", first.closed, later[0].closed, later[1].closed)
		}
	}
	files[0].file = first
	result, err := search(t.Context(), h, nil, Query{}, 100, PageScan)
	if err != nil || h.err != nil {
		t.Fatal(err, h.err)
	}
	if err := closeFiles(h.files); err != nil {
		t.Fatal(err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"6", "5"}) || result.Next == nil || result.Next.File != "audit.log.2" {
		t.Fatalf("requests %v, next %+v; want the first file's and a cursor to audit.log.2", refs, result.Next)
	}
	rest, err := searchPaths(t.Context(), paths, result.Next, Query{}, 100, PageScan)
	if refs := refsOf(rest.Items); err != nil || !slices.Equal(refs, []string{"4", "3", "2", "1"}) || rest.Next != nil {
		t.Fatalf("the rest: requests %v, next %+v (%v)", refs, rest.Next, err)
	}
}

// pausedContext runs act at the scan's first look at the context.
type pausedContext struct {
	context.Context
	once sync.Once
	act  func()
}

func (c *pausedContext) Err() error {
	c.once.Do(c.act)
	return c.Context.Err()
}

// The log's own eviction for disk pressure reaches a running search, which
// names the evicted file neither missing nor as its next one.
func TestPressureEvictionStopsSearch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path, archive := filepath.Join(dir, "audit.log"), filepath.Join(dir, "archive")
	oldest := filepath.Join(archive, "audit.log.1")
	log := audit.OpenAudit(path, audit.Settings{MaxBytes: 4 << 10, MaxFiles: 64, WhenFull: audit.FullEvict, Append: true,
		Storage: audit.Storage{Archive: archive, MinFree: 100}})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	// The first pass would evict the file; the next one waits for a rotation.
	eventually(t, "the first pass", func() bool { state, _ := log.Archive(); return state.TotalLog > 0 })
	writeAuditFile(t, oldest, 1, 2, "")
	// The scan pauses in the active file, so that file must hold a record.
	if err := log.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
		t.Fatal(err)
	}
	ctx := &pausedContext{Context: t.Context()}
	ctx.act = func() {
		eventually(t, "the eviction", func() bool {
			if err := log.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
				t.Error(err)
			}
			_, err := os.Lstat(oldest)
			return os.IsNotExist(err)
		})
	}
	result, err := SearchLog(ctx, log, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 0 || result.Next != nil || len(result.Missing) != 0 {
		t.Fatalf("requests %v, next %+v, missing %v; want none, no cursor and no missing file", refsOf(result.Items), result.Next, result.Missing)
	}
}

// eventually repeats try, once each tick, until it holds.
func eventually(t *testing.T, what string, try func() bool) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	limit := time.After(evictWait)
	for !try() {
		select {
		case <-tick.C:
		case <-limit:
			t.Errorf("timed out waiting for %s", what)
			return
		}
	}
}
