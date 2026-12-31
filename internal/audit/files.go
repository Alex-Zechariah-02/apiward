// The settings of the log, and the open of its active file, which changes nothing in it.

package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// fileMode is the owner-only permission audit files are created and corrected with.
const fileMode os.FileMode = 0o600

// Default size of the active audit file and the number of such files that
// bound the log folder (active plus rotated files not yet archived).
const (
	DefaultAuditBytes = 64 << 20
	DefaultAuditFiles = 8
)

// MaxAuditBytes is the largest file size gateway.audit_max_bytes accepts, and
// so the largest uncompressed size a compressed file's header may state.
// Ordinary records stop below it by what receipts need (receiptRoom).
const MaxAuditBytes = 1 << 30

// largestFile is the largest file that readers take: an earlier version could
// end one of MaxAuditBytes with the chain record of its last batch.
const largestFile = MaxAuditBytes + MaxRecordBytes

// Settings bound the log: the size of each file, how many files the log
// folder holds, what it does when its storage is full (FullRefuse or
// FullEvict), how many
// records its queue holds (QueueSize), its sync window (0: none) and
// whether it appends to the active file (Append) instead of zero-filling it
// ahead of the writer on Linux; copy-on-write file systems gain nothing from
// the fill.
type Settings struct {
	MaxBytes int64
	MaxFiles int
	WhenFull string
	Queue    int
	Window   time.Duration
	Append   bool
	// Privacy is how client addresses are recorded; the zero value records
	// them whole.
	Privacy Privacy
	// OutcomeWindow is the longest a request can live; after an unclean
	// stop, admissions this close to the last record without an outcome
	// are marked unknown (reconcile.go). 0 skips the check.
	OutcomeWindow time.Duration
	// Signer signs the chain's checkpoints; nil writes none.
	Signer Signer
	// Passive opens the log without an archiver: rotated files in Archive are read, none is moved or evicted (operator commands, which run while the gateway is stopped).
	Passive bool
	// Timeout is how long the oldest record may wait without progress before the log counts as failed (gateway.audit_timeout); 0 sets no limit.
	Timeout time.Duration
	// CheckPath checks the names of the deployment's files at each attempt to take the log's lock, before it makes the lock file; nil checks none (Own).
	CheckPath func() error
	Storage
}

// Storage is where rotated files go and how the log keeps its disks from
// filling. Archive is the folder rotated files move to; "" runs no
// archiver, so rotated files stay where they are and nothing is evicted.
// ArchiveBytes bounds the archive folder (0: no bound); Plain moves rotated
// files uncompressed; MinFree is the free share of a disk, in percent,
// below which the oldest files are evicted early (0: never); Reserve is the
// size of the reserve file (0: none).
type Storage struct {
	Archive      string
	ArchiveBytes int64
	Plain        bool
	MinFree      int
	Reserve      int64
}

// OpenAudit never fails: a log that cannot be opened refuses every
// acknowledgement and therefore every admission (OpenErr). Its writer goes on
// trying, unless the error is Fatal.
func OpenAudit(path string, s Settings) *AuditLog {
	a := newLog(path, s)
	a.start(s, nil)
	return a
}

// OpenOwned opens the security log using an already-acquired exclusive owner.
func OpenOwned(owner *securitylog.Owner, s Settings) *AuditLog {
	a := newLog(owner.Path(), s)
	a.start(s, owner)
	return a
}

// newLog is the log of path under s, its file not yet open.
func newLog(path string, s Settings) *AuditLog {
	return &AuditLog{
		boot:          NewRequestID()[:16],
		path:          path,
		maxBytes:      receiptBound(s.MaxBytes) - receiptRoom,
		maxFiles:      s.MaxFiles,
		opener:        os.OpenFile,
		lister:        listEnds,
		relist:        listOwn,
		lastName:      nameTime(time.Now()),
		evict:         s.WhenFull == FullEvict && s.Archive != "" && !s.Passive,
		window:        s.Window,
		prefill:       prefillSupported && !s.Append,
		privacy:       Privacy{Mode: s.Privacy.Mode, Key: bytes.Clone(s.Privacy.Key)},
		outcomeWindow: s.OutcomeWindow,
		signer:        s.Signer,
		queue:         make(chan *auditEntry, max(s.Queue, AuditQueueSize)),
		evictCh:       make(chan *auditEntry, 1),
		moved:         make(chan struct{}, 1),
		done:          make(chan struct{}),
		closer:        (*os.File).Close,
		syncer:        (*os.File).Sync,
		timeout:       s.Timeout,
		opening:       opening{refused: make(chan struct{}), last: make(chan struct{}), wake: make(chan struct{}, 1)},
	}
}

func (a *AuditLog) openFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	return a.opener(name, flag, perm)
}

// create makes the active file, or goes on with the one that an earlier attempt could
// not identify. The file is the log's own before anything else can fail: a later
// attempt deletes or renames no other file.
func (a *AuditLog) create() (*os.File, error) {
	if err := a.checkOwner(); err != nil {
		return nil, err
	}
	if a.created == nil {
		// 0600 keeps a new audit file readable and writable only by the gateway's user.
		file, err := a.openFile(a.path, os.O_CREATE|os.O_EXCL|os.O_RDWR, fileMode)
		if err != nil {
			return nil, err
		}
		a.created = file
	}
	info, err := a.created.Stat()
	if err != nil {
		return nil, err
	}
	file := a.created
	a.created = nil
	os.SameFile(info, info)
	a.activeInfo, a.fresh = info, true
	if a.owner != nil {
		if err := a.owner.Accept(file); err != nil {
			return nil, errors.Join(err, file.Close())
		}
	}
	return file, nil
}

// openActive checks and opens the active file, or makes one private to this
// user, and finds the rotated files and the file's logical end (End). A
// non-empty file whose content does not end with a newline holds an incomplete
// record from a crash. Its offset is returned, or -1 when the file is complete.
func (a *AuditLog) openActive() (int64, error) {
	if err := a.checkOwner(); err != nil {
		return -1, err
	}
	info, err := os.Lstat(a.path)
	exists := err == nil
	if exists {
		// Windows reads a file's identity from its path at the first
		// comparison and keeps it; comparing now fixes the file checked here.
		os.SameFile(info, info)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return -1, err
	case !info.Mode().IsRegular():
		return -1, fmt.Errorf("%s is not a regular file", a.path)
	}

	set, err := rotatedFiles(a.path, a.maxBytes)
	if err != nil {
		return -1, err
	}
	a.rotated, a.rotatedBytes = set.count, set.bytes
	// The listing takes time in which another folder can come to stand here, and the open may make a file.
	if err := a.checkOwner(); err != nil {
		return -1, err
	}
	file, err := a.openFile(a.path, os.O_CREATE|os.O_RDWR, fileMode)
	if err != nil {
		return -1, err
	}
	if a.owner != nil {
		if err := a.owner.Accept(file); err != nil {
			return -1, errors.Join(err, file.Close())
		}
	}
	opened, err := file.Stat()
	if err != nil {
		return -1, errors.Join(err, file.Close())
	}
	if !opened.Mode().IsRegular() {
		return -1, errors.Join(fmt.Errorf("%s is not a regular file", a.path), file.Close())
	}
	if exists && !os.SameFile(info, opened) {
		return -1, errors.Join(fmt.Errorf("%s changed before it could be opened", a.path), file.Close())
	}
	os.SameFile(opened, opened)
	a.file = file
	a.activeInfo = opened
	end, err := End(file)
	if err != nil {
		return -1, err
	}
	incomplete, err := incompleteRecord(file, end)
	if err != nil {
		return -1, err
	}
	a.size, a.filled, a.floor = end, end, end
	return incomplete, nil
}

// incompleteRecord returns the offset of an unterminated last record of the
// file's content, which ends at end, or -1.
func incompleteRecord(file io.ReaderAt, end int64) (int64, error) {
	if end == 0 {
		return -1, nil
	}
	start := max(end-MaxRecordBytes, 0)
	tail := make([]byte, end-start)
	if err := readAt(file, tail, start); err != nil {
		return -1, err
	}
	if tail[len(tail)-1] == '\n' {
		return -1, nil
	}
	return start + int64(bytes.LastIndexByte(tail, '\n')+1), nil
}
