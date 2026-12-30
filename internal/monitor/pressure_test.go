// A search that runs while the log evicts for disk pressure: it holds none of
// the files it has not reached, so the log frees their space.

package monitor

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// evictWait bounds the wait for one pass of the archiver. About 20 saves come before
// it, and a disk that other work keeps busy can hold one save for seconds.
const evictWait = time.Minute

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

// The log evicts beside a running search, which then names the evicted file
// neither missing nor as its next one.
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
		if n := held(t, oldest); n != 0 {
			t.Errorf("the search keeps %d descriptors, and so the space, of the evicted file", n)
		}
	}
	result, err := SearchLog(ctx, log, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 0 || result.Next != nil || len(result.Missing) != 0 {
		t.Fatalf("requests %v, next %+v, missing %v; want none, no cursor and no missing file", refsOf(result.Items), result.Next, result.Missing)
	}
}

// held counts this process's descriptors of path, on Linux.
func held(t *testing.T, path string) int {
	t.Helper()
	if runtime.GOOS != "linux" {
		return 0 // an open file here cannot be deleted
	}
	const folder = "/proc/self/fd"
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Error(err)
	}
	n := 0
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(folder, entry.Name()))
		if err == nil && strings.HasPrefix(target, path) {
			n++
		}
	}
	return n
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
