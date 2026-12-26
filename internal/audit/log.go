// The audit log's state: what the writer owns, what readers outside it may
// load, and how a failure that no recovery covers stops admission.

package audit

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// usageState records the active file's bytes in active, the active folder's
// bytes in used, and the file count in files.
type usageState struct {
	active, used, files int64
}

// AuditLog writes events to a local file. Events that gate a decision wait
// until the batch containing them has been synced to disk; other events are
// queued without blocking and counted when they cannot be queued.
//
// An event is accepted when enqueue puts it in the queue. Every accepted event
// is written in order by the one writer, which ends only once close has
// closed the queue and every event in it has been written; so a close that
// returns nil means every accepted event, and the count of every refused one,
// is in the file and synced.
//
// On Linux, unless the settings ask to append, the active file is filled with
// zero bytes ahead of the writer and written in place; its content ends at
// End. The active file is rotated to a time-named file before it would
// exceed maxBytes; the archiver (archive.go) compresses rotated files, moves
// them to the archive folder and evicts the oldest, each recorded first.
// Under FullRefuse the log refuses records, and so protected admission, once
// the active folder holds maxFiles × maxBytes, until files are moved away.
type AuditLog struct {
	boot     string // distinguishes event identities across runs; writer only
	path     string
	maxBytes int64
	maxFiles int
	opener   func(string, int, os.FileMode) (*os.File, error)
	// lister lists a Snapshot's files; never changes.
	lister func(ctx context.Context, active string, archive folder) (Listing, error)
	file   *os.File // used only by the writer, which closes it as it ends
	size   int64    // logical size of the active file; used only by the writer
	// prefill zero-fills the active file ahead of the writer up to filled,
	// its physical size (see fill.go); used only by the writer.
	prefill bool
	filled  int64
	// floor is where the active file's records other than receipts end, which
	// can be past maxBytes; used only by the writer.
	floor int64
	// spare marks an active file that a full log opened (closeFull) and that
	// has no ordinary record yet; used only by the writer.
	spare   bool
	rotated int // rotated files in the active folder; used only by the writer
	// rotatedBytes is their total size; used only by the writer.
	rotatedBytes int64
	// encoded is the last batch's memory, reused by the next batch; used
	// only by the writer.
	encoded []byte
	// seq numbers records in file order; used only by the writer.
	seq uint64
	// marker names the rotated file the next write must record first, set
	// when a rotation's marker is not yet written; used only by the writer.
	marker string
	evict  bool // the archiver deletes the oldest files, recorded first
	// privacy is how client addresses are recorded; never changes.
	privacy Privacy
	// outcomeWindow bounds reconciliation after an unclean stop.
	outcomeWindow time.Duration
	// head is the chain head of the batches written in this run, and
	// signer signs its checkpoints (chain.go); used only by the writer.
	head           [sha256.Size]byte
	signer         Signer
	chainBatches   atomic.Uint64
	lastCheckpoint atomic.Pointer[Checkpoint]
	// window is how long a batch with siblings waits for more events
	// before its sync; 0 syncs each batch as soon as it is drained.
	window  time.Duration
	openErr error // why openAudit could not open the file; never changes
	queue   chan *auditEntry
	// places counts queue places reserved and not yet taken by the writer:
	// the one authority for RecordRoom, so concurrent senders cannot pass it.
	places atomic.Int64
	// startup retains unsynced recovery work across storage outages.
	startup []*auditEntry
	// repair records the torn last line of an earlier run, nil once synced:
	// until then the next batch starts with the line's terminator and it.
	repair  *auditEntry
	evictCh chan *auditEntry
	late    lateEntries
	// moved tells the writer a rotated file left the active folder.
	moved  chan struct{}
	health atomic.Int32 // logHealth: writing, full, down, noSpace, or terminal failed
	// spaceFails counts writes refused for want of space; the archiver evicts
	// one file on the log disk for each.
	spaceFails atomic.Uint64
	// spaceSettled is the spaceFails count when writing last resumed; only
	// the writer stores it.
	spaceSettled atomic.Uint64
	// spaceSince is when the log ran out of space; downSince when it went
	// down, suspect the file it left and suspectEnd the end of its last
	// synced batch; used only by the writer.
	spaceSince, downSince time.Time
	downReason, suspect   string
	suspectEnd            int64
	// fresh marks an active file opened by a recovery that holds no synced
	// record yet, and replaced is when the last replacement began; used
	// only by the writer.
	fresh    bool
	replaced time.Time
	// lastName is the time in the last rotated name, or of the start before
	// the first one. It only rises; written only by the writer, under turn.
	lastName time.Time
	// reservePath is the general reserve file ("" for none); evictReservePath
	// is the eviction reserve file used only by commitEviction under noSpace.
	reservePath      string
	evictReservePath string
	// archive moves, compresses and evicts rotated files; nil without an
	// archive folder.
	archive *archiver
	lost    atomic.Uint64 // events refused and not yet counted in the file
	// lossTotal, evictions and recoveries count, since the start, the
	// refused events written in loss records, the files evicted and the
	// files replaced after a failed sync, for the metrics.
	lossTotal  atomic.Uint64
	evictions  atomic.Uint64
	recoveries atomic.Int64
	accepted   atomic.Uint64 // events queued
	usage      atomic.Pointer[usageState]
	summary    ingressSummary
	saves      saves
	written    atomic.Uint64 // queued events written and synced
	// mu orders queueing against closing: enqueue holds it shared while it
	// checks closing and queues, and close holds it exclusively while it sets
	// closing and closes the queue. Neither blocks while holding it.
	mu      sync.RWMutex
	closing bool
	// Lock order: removal, then turn. The writer takes turn alone, and
	// nothing lists a folder under turn, so no listing delays a record.
	//
	// removal is held to remove a rotated file, and by a Snapshot while its
	// files must stay.
	removal sync.Mutex
	// newest is the newest file evicted since the start; held under removal.
	newest string
	// turn is held while the active file is renamed and replaced, and by a
	// Snapshot while it opens that file.
	turn      sync.Mutex
	done      chan struct{} // closed when the writer has ended
	fileErr   error         // the result of closing the file; set by the writer before done
	owner     *securitylog.Owner
	ownerOnce sync.Once
	ownerErr  error
	ownerFree atomic.Bool
}

func (a *AuditLog) checkOwner() error {
	if a.owner == nil {
		return nil
	}
	return a.owner.Check()
}

// releaseOwner releases the log family's lock once both the writer and archiver
// have returned; calling it while either worker can still touch files is a no-op.
func (a *AuditLog) releaseOwner() error {
	if a.owner == nil {
		return nil
	}
	if !a.Closed() || !a.archive.closed() {
		return nil
	}
	a.ownerOnce.Do(func() {
		a.ownerErr = a.owner.Close()
		a.ownerFree.Store(true)
	})
	return a.ownerErr
}

// Released reports whether the log's ownership lock has been released (or was
// never acquired).
func (a *AuditLog) Released() bool {
	return a.owner == nil || a.ownerFree.Load()
}

// Fail stops admission until a restart: for a log that never opened, or an
// administrator outcome that could not be recorded (its reconciliation runs
// at the next start).
func (a *AuditLog) Fail(err error) {
	if a.failHealth() {
		slog.Error("audit log failed; protected admission disabled", "error", err)
	}
}

// Usage reports the active file's size and the number of files, each with
// its limit, as last stored by the writer.
func (a *AuditLog) Usage() (activeBytes, activeLimit, files, filesLimit int64) {
	u := a.snapshot()
	return u.active, a.maxBytes, u.files, int64(a.maxFiles)
}

func (a *AuditLog) snapshot() usageState {
	if p := a.usage.Load(); p != nil {
		return *p
	}
	return usageState{}
}

// Failed reports whether the log refuses new records: it has failed, its
// folder is full under FullRefuse, the file system has no space, or the
// active file is being replaced.
func (a *AuditLog) Failed() bool {
	return a.currentHealth() != healthWriting
}

// OpenErr is why the log could not open its file, or nil.
func (a *AuditLog) OpenErr() error { return a.openErr }

func (a *AuditLog) Path() string { return a.path }

// Lost is the number of refused events not yet counted in the file.
func (a *AuditLog) Lost() uint64 { return a.lost.Load() }

// Closed reports whether the writer has ended; it closes its file first.
func (a *AuditLog) Closed() bool {
	select {
	case <-a.done:
		return true
	default:
		return false
	}
}
