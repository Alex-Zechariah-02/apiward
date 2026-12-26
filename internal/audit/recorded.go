// What the archiver remembers of the files that a pass did not finish. Of a file
// that has its copy and its receipt and could not be deleted, it retries only the
// deletion: a copy and a receipt at each pass would use up the room that a full
// log keeps for receipts. Before it deletes the file, it reads the file and its
// copy to prove that the copy holds the same. Kept in memory: after a restart such
// a file gets one more receipt.

package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// errUndeleted marks a file that has its copy and could not be deleted.
var errUndeleted = errors.New("not deleted yet")

// recorded is what the archiver knows of the file of one name in the log folder.
type recorded struct {
	state    fileState
	size     int64
	changed  time.Time
	file     os.FileInfo // the file before this turn read it
	copy     string      // of a recorded file, as the next four
	stored   os.FileInfo // the copy as it was proven
	archived bool        // whether the copy is in the archive folder or the log folder
	judged   bool        // whether it was read beside the archived file of its name
	replaced bool        // whether that one is whole and this one damaged
	digest   string      // of the file's records, as its receipt says
	// The file rests until next; each failure in a row doubles wait.
	wait time.Duration
	next time.Time
}

// The first and the longest rest of a file whose reading ended in a failure, so
// a large file is not read at each pass.
const (
	firstRest = archiveCheck
	longRest  = 10 * time.Minute
)

// rest leaves the file alone for a while, twice as long as the last time.
func (p *recorded) rest() {
	p.wait = min(max(2*p.wait, firstRest), longRest)
	p.next = time.Now().Add(p.wait)
}

// begin finds what is known of f, or starts with what f is now. rests means that
// f is left alone in this pass.
func (r *archiver) begin(f securitylog.File) (p *recorded, rests bool, err error) {
	info, err := securitylog.Look(f.Path())
	if errors.Is(err, fs.ErrNotExist) {
		return &recorded{}, false, errGone
	}
	if err != nil {
		return &recorded{}, false, err
	}
	p = r.recorded[f.Name]
	if p != nil && info.Size() == p.size && info.ModTime().Equal(p.changed) {
		p.file = info
		return p, time.Now().Before(p.next), nil
	}
	p = &recorded{size: info.Size(), changed: info.ModTime(), file: info}
	r.recorded[f.Name] = p
	r.tell()
	return p, false, nil
}

// prune drops the files that are no longer in the log folder.
func (r *archiver) prune(files []securitylog.File) {
	maps.DeleteFunc(r.recorded, func(name string, _ *recorded) bool {
		return !slices.ContainsFunc(files, func(f securitylog.File) bool { return f.Name == name && f.Dir == r.live })
	})
	r.tell()
}

// copyName is the name of the copy that the archiver makes of f.
func (r *archiver) copyName(f securitylog.File) string {
	if f.Packed || r.plain {
		return f.Name
	}
	return f.Name + securitylog.PackedSuffix
}

// copied reports whether the recorded copy is still where its receipt says, and
// notes it as it is now, before it is read. One
// that cannot be seen, as on a disk that went, counts as gone, and the file is
// copied again.
func (r *archiver) copied(p *recorded) bool {
	root, err := r.holder(p)
	if err != nil {
		return false
	}
	info, err := root.Lstat(p.copy)
	closed := root.Close()
	if err != nil {
		return false
	}
	if closed != nil || !info.Mode().IsRegular() || info.Size() != p.stored.Size() {
		return false
	}
	p.stored = info
	return true
}

// unchanged returns an error unless the file f and its copy are the two that were
// proven to hold the same.
func (r *archiver) unchanged(f securitylog.File, p *recorded) error {
	root, err := r.holder(p)
	if err != nil {
		return err
	}
	held, err := root.Lstat(p.copy)
	if err == nil {
		err = securitylog.Unchanged(p.stored, held)
	}
	if err := errors.Join(err, root.Close()); err != nil {
		return fmt.Errorf("looking at its copy: %w", err)
	}
	now, err := securitylog.Look(f.Path())
	if err != nil {
		return err
	}
	return securitylog.Unchanged(p.file, now)
}

// holder opens the folder of the recorded copy.
func (r *archiver) holder(p *recorded) (*os.Root, error) {
	if p.archived {
		return r.own.Open()
	}
	return os.OpenRoot(r.live)
}

// retry deletes the recorded file f once its copy is proved, and reports whether
// it was. Without a proof and an error, f must be archived again. While f
// cannot be deleted it reads neither file.
func (r *archiver) retry(f securitylog.File, p *recorded) (proved bool, err error) {
	if err := deletable(f); err != nil {
		return false, err
	}
	proved, err = r.proved(f, p)
	if err != nil {
		return false, err
	}
	if !proved {
		p.state = fileNew
		return false, nil
	}
	return true, r.release(f, p)
}

// proved reports whether the recorded copy holds what f holds, and f what its
// receipt says. It reads each of the two once. A copy that cannot be read counts
// as gone.
func (r *archiver) proved(f securitylog.File, p *recorded) (bool, error) {
	// A copy under the name of the file has its bytes; another is compressed.
	packed := p.copy != f.Name
	want, err := r.content(f, packed, p.size)
	if err != nil {
		return false, err
	}
	if packed && want != p.digest {
		return false, nil
	}
	root, err := r.holder(p)
	if err != nil {
		return false, err
	}
	got, err := securitylog.Sum(root, p.copy, packed, p.size)
	return err == nil && got == want, root.Close()
}

// content is the SHA-256 of the records of f, or of its bytes, at most limit.
func (r *archiver) content(f securitylog.File, records bool, limit int64) (sum string, err error) {
	if records {
		e, err := describe(r.ctx, f.Path(), "")
		return e.Digest, err
	}
	root, err := os.OpenRoot(r.live)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return securitylog.Sum(root, f.Name, false, limit)
}

// release deletes the recorded file f from the log folder once no Snapshot needs
// it to stay. It stays when it or its copy changed since the two were proven, also
// during that wait.
func (r *archiver) release(f securitylog.File, p *recorded) error {
	if err := r.remove(f, p); err != nil {
		return fmt.Errorf("%w: %w", errUndeleted, err)
	}
	delete(r.recorded, f.Name)
	r.log.liveChanged()
	return securitylog.SyncDir(r.live)
}

func (r *archiver) remove(f securitylog.File, p *recorded) error {
	r.log.removal.Lock()
	defer r.log.removal.Unlock()
	if err := r.log.checkOwner(); err != nil {
		return err
	}
	// Looked at last, so only a change in this instant is missed.
	if err := r.unchanged(f, p); err != nil {
		return err
	}
	return os.Remove(f.Path())
}
