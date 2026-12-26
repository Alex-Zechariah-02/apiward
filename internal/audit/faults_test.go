// One file at fault never stops the others, never makes the archive unusable and
// never costs a whole copy.

package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// faulty is a full log whose oldest rotated file gets a fault.
type faulty struct {
	*testing.T
	log    *AuditLog
	r      *archiver
	file   securitylog.File
	copied string // its path in the archive
}

// pack compresses the file in the log folder, as while the archive was away.
func (f *faulty) pack() {
	f.Helper()
	if _, err := pack(f.Context(), f.file.Path(), f.r.live, unboundedArchive); err != nil {
		f.Fatal(err)
	}
	if err := os.Remove(f.file.Path()); err != nil {
		f.Fatal(err)
	}
	f.file = stored(f.T, f.log.path, f.r.dir, f.r.live)[0]
}

// store gives the archive a copy of the file and no receipt, as before a crash.
func (f *faulty) store() {
	f.Helper()
	if _, copied, err := f.r.deliver(f.file); err != nil || !copied {
		f.Fatalf("storing the copy: %t (%v)", copied, err)
	}
}

// header damages the start of a compressed file.
func header(data []byte) { data[0] ^= 0xff }

// put writes other content under the name of the copy.
func (f *faulty) put(text string) {
	f.Helper()
	if err := os.WriteFile(f.copied, []byte(text), 0o600); err != nil {
		f.Fatal(err)
	}
}

func TestOneFaultyFileHurtsNoOther(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		plain    bool
		fault    func(f *faulty)
		gone     bool // whether the file leaves the log folder
		state    fileState
		receipts int
		whole    bool // whether the archive's copy must stay as it is
	}{
		"cannot be read": {state: fileUnread, fault: func(f *faulty) {
			if runtime.GOOS == "windows" || os.Geteuid() == 0 {
				f.Skip("no mode bit keeps this user from reading")
			}
			path := f.file.Path()
			if err := os.Chmod(path, 0); err != nil {
				f.Fatal(err)
			}
			f.Cleanup(func() {
				if err := os.Chmod(path, 0o600); err != nil {
					f.Error(err)
				}
			})
		}},
		"damaged header": {state: fileDamaged, fault: func(f *faulty) {
			f.pack()
			quietly(f.T, f.file.Path(), header)
		}},
		"damaged header beside a whole copy": {state: fileUnproven, whole: true, fault: func(f *faulty) {
			f.pack()
			f.store()
			quietly(f.T, f.file.Path(), header)
		}},
		"damaged payload beside a whole copy": {state: fileSpare, whole: true, fault: func(f *faulty) {
			f.pack()
			f.store()
			quietly(f.T, f.file.Path(), damage)
		}},
		"both damaged": {state: fileDamaged, whole: true, fault: func(f *faulty) {
			f.pack()
			f.store()
			quietly(f.T, f.file.Path(), damage)
			quietly(f.T, f.copied, damage)
		}},
		"damaged payload alone": {state: fileDamaged, fault: func(f *faulty) {
			f.pack()
			quietly(f.T, f.file.Path(), damage)
		}},
		"damaged copy": {gone: true, receipts: 1, fault: func(f *faulty) {
			f.pack()
			f.store()
			quietly(f.T, f.copied, damage)
		}},
		"damaged plain copy": {plain: true, state: fileTaken, whole: true, fault: func(f *faulty) {
			f.store()
			quietly(f.T, f.copied, damage)
		}},
		"foreign file at the name": {state: fileTaken, whole: true, fault: func(f *faulty) {
			f.pack()
			f.put("foreign")
		}},
		"foreign file at the name of a plain file": {gone: true, receipts: 1, whole: true, fault: func(f *faulty) {
			f.put("foreign")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			r.plain = tc.plain
			files := stored(t, a.path, r.dir, r.live)
			next := files[1]
			f := &faulty{T: t, log: a, r: r, file: files[0], copied: filepath.Join(r.dir, r.copyName(files[0]))}
			tc.fault(f)
			var before []byte
			if tc.whole {
				before = readBytes(t, f.copied)
			}
			for range 3 {
				r.pass()
				if !r.usable.Load() {
					t.Fatal("the archive is reported unusable")
				}
			}
			if fileExists(next.Path()) || !fileExists(filepath.Join(r.dir, r.copyName(next))) {
				t.Error("the next file is not archived")
			}
			if fileExists(f.file.Path()) == tc.gone {
				t.Errorf("the file left the log folder: %t, want %t", !tc.gone, tc.gone)
			}
			if tc.whole && !bytes.Equal(readBytes(t, f.copied), before) {
				t.Error("the file in the archive changed")
			}
			if !tc.whole && fileExists(f.copied) != tc.gone {
				t.Errorf("the archive holds the file: %t, want %t", !tc.gone, tc.gone)
			}
			if n := r.receipts(t, f.file); n != tc.receipts {
				t.Errorf("%d receipts, want %d", n, tc.receipts)
			}
			// One try in three passes: the file rests.
			if p := r.recorded[f.file.Name]; !tc.gone && (p == nil || p.state != tc.state || p.wait != firstRest) {
				t.Errorf("the file is remembered as %+v, want state %d after one try", p, tc.state)
			}
		})
	}
}

// An error of an unknown kind is the file's while the folders work, and theirs
// when they do not.
func TestUnknownErrorAsksTheFolders(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]bool{"folders work": false, "archive broken": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a, r := fullLog(t)
			first := stored(t, a.path, r.dir, r.live)[0]
			if broken {
				if err := os.Rename(r.dir, r.dir+"-aside"); err != nil {
					t.Fatal(err)
				}
			}
			p := &recorded{}
			err := r.decide(first, p, errors.New("unknown"))
			if (err != nil) != broken || r.usable.Load() == broken || (p.wait != 0) == broken {
				t.Errorf("the pass ends: %v, the archive usable %t, the file rests %v; want the folder at fault %t", err, r.usable.Load(), p.wait, broken)
			}
		})
	}
}

// Without a receipt nothing is deleted, and the pass ends: no other file could
// be recorded.
func TestRefusedReceiptEndsThePass(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	files := stored(t, a.path, r.dir, r.live)
	var err error
	for err == nil {
		err = a.commitReceipt(t.Context(), Event{Kind: KindArchived, File: "audit-1.log", Target: placeArchive})
	}
	if !errors.Is(err, errStorageFull) {
		t.Fatalf("the last receipt: %v, want %v", err, errStorageFull)
	}
	r.pass()
	for _, f := range files {
		if !fileExists(f.Path()) {
			t.Errorf("%s was deleted without a receipt", f.Name)
		}
	}
	if len(r.recorded) != 1 || !r.usable.Load() {
		t.Errorf("%d files were tried, the archive usable %t; want one, and usable", len(r.recorded), r.usable.Load())
	}
}

// A file that cannot be deleted is not evicted, and no record says that it was.
func TestHeldFileIsNotEvicted(t *testing.T) {
	t.Parallel()
	a, r := fullLog(t)
	first := stored(t, a.path, r.dir, r.live)[0]
	free := pin(t, first.Path())
	err := r.evict(securitylog.Eviction{File: first, Reason: evictLog})
	free()
	if !errors.Is(err, securitylog.ErrUnreadable) {
		t.Errorf("evicting a held file: %v, want %v, which lets the pass go on", err, securitylog.ErrUnreadable)
	}
	for _, e := range records(t, a.path) {
		if e.Kind == KindEvicted {
			t.Errorf("the log says that %s was evicted", e.File)
		}
	}
}
