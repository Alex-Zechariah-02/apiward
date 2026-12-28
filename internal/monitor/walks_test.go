// Walks over the files of a test log, and what they open and read.

package monitor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// snapshotOf is the snapshot of a log whose files are paths, newest first.
func snapshotOf(paths ...string) (audit.Snapshot, error) {
	s := audit.Snapshot{Path: paths[0]}
	for _, path := range slices.Backward(paths[1:]) {
		file, ok := securitylog.Parse(filepath.Base(path), paths[0])
		if !ok {
			return s, fmt.Errorf("%s is not a rotated name", path)
		}
		file.Dir = filepath.Dir(path)
		s.Files = append(s.Files, file)
	}
	active, err := audit.OpenLog(paths[0])
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.Active = active
	s.Synced, err = active.End()
	return s, err
}

// byPath opens f where the listing found it.
func byPath(f securitylog.File) (audit.LogReader, error) { return audit.OpenLog(f.Path()) }

// pathWalk is a walk over the log whose files are always paths, newest first.
func pathWalk(paths ...string) *walk {
	return &walk{open: byPath, snapshot: func(read func(audit.Snapshot) error) error {
		s, err := snapshotOf(paths...)
		if err != nil {
			return err
		}
		return read(s)
	}}
}

func searchPaths(ctx context.Context, paths []string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	return pathWalk(paths...).search(ctx, start, query, limit, scan)
}

// folderWalk is a walk over the files that the folders of a log hold.
func folderWalk(active, archive string) *walk {
	return &walk{open: byPath, snapshot: func(read func(audit.Snapshot) error) error {
		s, err := snapshotOf(active)
		if err != nil {
			return err
		}
		if s.Listing, err = audit.ListFiles(active, archive); err != nil {
			return err
		}
		if s.Evicted, err = audit.Tombstones(active); err != nil {
			return err
		}
		return read(s)
	}}
}

// evicted makes name the newest file that the log of w has evicted.
func (w *walk) evicted(name string) {
	list := w.snapshot
	w.snapshot = func(read func(audit.Snapshot) error) error {
		return list(func(s audit.Snapshot) error {
			s.Newest = name
			return read(s)
		})
	}
}

// ledger counts what a walk opens and reads through it.
type ledger struct {
	opened     []string
	bytes      int64
	open, most int
	act        func() // runs once, at the first read
}

func (l *ledger) watch(w *walk) {
	w.open = func(f securitylog.File) (audit.LogReader, error) {
		file, err := byPath(f)
		if err != nil {
			return nil, err
		}
		l.opened = append(l.opened, f.Name)
		l.open++
		l.most = max(l.most, l.open)
		return &counted{LogReader: file, ledger: l}, nil
	}
}

type counted struct {
	audit.LogReader
	ledger *ledger
}

func (c *counted) ReadAt(p []byte, off int64) (int, error) {
	if act := c.ledger.act; act != nil {
		c.ledger.act = nil
		act()
	}
	n, err := c.LogReader.ReadAt(p, off)
	c.ledger.bytes += int64(n)
	return n, err
}

func (c *counted) Close() error {
	c.ledger.open--
	return c.LogReader.Close()
}

// smallReads is how often a scan reads a small file: whole for its startup section,
// and again for its records.
const smallReads = 2

// listLog lists the files of a log at rest and names the missing ones, which a
// search of the whole log finds.
func listLog(active, archive string) (paths, missing []string, err error) {
	w := folderWalk(active, archive)
	result, err := w.search(context.Background(), nil, Query{}, ExportRows, ExportScan)
	for _, f := range w.files {
		paths = append(paths, f.Path())
	}
	return paths, result.Missing, err
}

// packedLog writes a log of an active file and count packed ones before it,
// two requests each, and returns its walk, its active file and the content
// bytes of its newest packed file.
func packedLog(t *testing.T, count int) (w *walk, active string, size int64) {
	t.Helper()
	active = filepath.Join(t.TempDir(), "audit.log")
	for n := 1; n <= count; n++ {
		path := fmt.Sprintf("%s.%d", active, n)
		writeAuditFile(t, path, 2*n-1, 2*n, "")
		if n > 1 {
			prependMarker(t, path, fmt.Sprintf("audit.log.%d", n-1))
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		size = info.Size()
		replacePacked(t, path)
	}
	writeAuditFile(t, active, 2*count+1, 2*count+2, "")
	prependMarker(t, active, fmt.Sprintf("audit.log.%d", count))
	return folderWalk(active, ""), active, size
}
