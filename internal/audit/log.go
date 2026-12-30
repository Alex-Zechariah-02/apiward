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
// bytes in used, and the file count in files; doubts is as in Snapshot.
type usageState struct {
	active, used, files int64
	doubts              []Doubt
}

// Doubt is a file that a failed write left: its bytes from End on do not count.
type Doubt struct {
	File, Reason string
	End          int64
}

// AuditLog writes events to a local file. Events that gate a decision wait
// until the batch containing them has been synced to disk; other events are
// queued without blocking and counted when they cannot be queued.
//
// An event is accepted when enqueue puts it in the queue. Every accepted event
// is written in order by the one writer, which ends only once the drain has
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
	closer   func(*os.File) error // closes the active file as the writer ends
	syncer   func(*os.File) error // syncs what an opened file holds, before its first record
	// lister lists a Snapshot's files; never changes.
	lister func(ctx context.Context, active string, archive folder) (Listing, error)
	// relist lists once more the files of an archive that went away during the
	// start; never changes.
	relist func(active string, archive *securitylog.Archive, list lister) (Listing, error)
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
	window time.Duration
	queue  chan *auditEntry
	// places counts the queue places of the events queued and of those in the
	// writer's batch until it is settled: the one authority for RecordRoom, so
	// concurrent senders cannot pass it.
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
	health atomic.Int32 // logHealth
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
	// later are the replacements that failed too before a record named suspect.
	later []Doubt
	// fresh marks an active file opened by a recovery that holds no synced
	// record yet, and replaced is when the last replacement ended, also one that
	// failed; used only by the writer.
	fresh    bool
	replaced time.Time
	// created is a new active file whose identity could not be read yet: only its
	// handle can show that the file at the path is the log's own; writer only.
	created *os.File
	// unsent is the summary that a lost folder or lock kept out of the file; writer only.
	unsent *auditEntry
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
	// producers registers whoever may still submit a record; the drain closes it
	// before it closes the queue. refused counts the records that no loss count
	// covers.
	producers producers
	refused   refusals
	drain     drain
	// startBy is the bound for the first write of the closing batch, zero for
	// every other write; used only by the writer.
	startBy time.Time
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
	turn       sync.Mutex
	done       chan struct{} // closed when the writer has ended
	activeInfo os.FileInfo   // identity of the active file, nil while the log has none; protected by turn
	owner      *securitylog.Owner
	// progress is the clock of the queue, and timeout how long its oldest record
	// may wait before the writer counts as stalled (0: for ever); never changes.
	progress progress
	timeout  time.Duration
	opening  opening
	absence  // used only by the writer
}

// Fail stops admission until a restart: for a log that can never open, or an
// administrator outcome that could not be recorded (its reconciliation runs
// at the next start).
func (a *AuditLog) Fail(err error) {
	if a.failHealth() {
		diagnose(slog.LevelError, "audit log failed; protected admission disabled", "error", err)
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

// Failed reports whether the log refuses new records: it has failed, is not open
// yet or has lost its folder or lock, records of the start are not saved, its
// folder is full under FullRefuse, the file system has no space, the active file is
// being replaced, or the writer is stalled. It never waits for the disk.
func (a *AuditLog) Failed() bool {
	return a.currentHealth() != healthWriting || a.opening.owed.Load() > 0 || a.progress.stalled(a.timeout)
}

// Path is the active file's path, with its links resolved once the log has its lock.
func (a *AuditLog) Path() string {
	path, _ := a.view()
	return path
}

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
