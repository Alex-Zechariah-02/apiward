// The archiver: one goroutine beside the writer. After each rotation, and
// every archiveCheck, it compresses each rotated file in the active folder
// into the archive folder (or, while that folder fails, into the active
// folder), records audit.archived through the writer and only then deletes
// the original; it moves files compressed in the active folder once the
// archive works again. Under FullEvict it then keeps both folders within
// their bounds and the disks above their free-space threshold by evicting
// the oldest files, each recorded first (evict.go), and it keeps the reserve
// file. It never runs on the request path and never holds the writer: its
// records queue like any other caller's.

package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// archiveCheck is how often the archiver looks without a rotation: the
// folders' state, the disks' free space and the archive's health (the
// kubelet's housekeeping interval).
const archiveCheck = 10 * time.Second

// defaultReservePause is how long the reserve is not made again after a
// release, so a disk near full does not release and rewrite it over and over
// (the kubelet waits its eviction-pressure transition period the same way).
const defaultReservePause = time.Minute

// recordWait bounds one wait for an archiver record; past it the file is
// left for the next pass.
const recordWait = 30 * time.Second

// The labels of the active and the archive folder in audit records.
const (
	placeLive    = "live"
	placeArchive = "archive"
)

type archiver struct {
	log            *AuditLog
	live           string // the active file's folder
	dir            string // the archive folder
	budget         int64  // the archive folder's bound; 0 for none
	plain          bool   // move rotated files uncompressed
	minFree        float64
	reserve        int64
	generalReserve int64
	evictReserve   int64
	wake           chan struct{}
	stop           chan struct{}
	done           chan struct{}
	halted         sync.Once
	ctx            context.Context
	cancel         context.CancelFunc
	// Published for the metrics and alerts: whether the archive folder
	// took the last probe, its bytes, the rotated files not yet archived,
	// the disks' free and total bytes (-1 unknown), pressure evictions and
	// the reserve bytes in place.
	usable          atomic.Bool
	stored, waiting atomic.Int64
	logSpace        atomic.Pointer[diskSpace]
	archiveSpace    atomic.Pointer[diskSpace]
	pressure        atomic.Int64
	held            atomic.Int64
	// spaceSeen is the spaceFails count last answered by an eviction; archiver only.
	spaceSeen uint64
	// released and evictReleased hold when each reserve was last released
	// (with its monotonic reading), nil before the first release.
	released      atomic.Pointer[time.Time]
	evictReleased atomic.Pointer[time.Time]
	pause         time.Duration
	// own tells whether dir is the log's archive, and away whether the last
	// failure noted was that it is not; both are the archiver's.
	own      *securitylog.Archive
	away     bool
	recorded map[string]*recorded // by name, the files of the log folder that a pass did not finish
	// failed is why copies into the archive fail, nil while they work, and missed
	// the file whose copy failed last, "" after one that worked.
	failed error
	missed string
	// known is what the readers must know of those files; stored by the archiver.
	known atomic.Pointer[map[string]bool]
}

func newArchiver(log *AuditLog, s Storage) *archiver {
	ctx, cancel := context.WithCancel(context.Background())
	general, evict := securitylog.SplitReserve(s.Reserve)
	r := &archiver{log: log, own: archiveOf(log.path, s.Archive), live: filepath.Dir(log.path), dir: s.Archive, budget: s.ArchiveBytes, plain: s.Plain,
		recorded: map[string]*recorded{}, minFree: float64(s.MinFree) / 100, reserve: s.Reserve, generalReserve: general, evictReserve: evict, pause: defaultReservePause, wake: make(chan struct{}, 1), stop: make(chan struct{}),
		done: make(chan struct{}), ctx: ctx, cancel: cancel}
	r.usable.Store(true)
	// The first probe starts from usable so note logs a failure once.
	r.check()
	return r
}

// signal wakes the archiver without waiting; nil (no archiver) ignores it.
func (r *archiver) signal() {
	if r == nil {
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *archiver) run() {
	defer close(r.done)
	tick := time.NewTicker(archiveCheck)
	defer tick.Stop()
	for r.ctx.Err() == nil {
		r.pass()
		select {
		case <-r.stop:
			return
		case <-r.wake:
		case <-tick.C:
		}
	}
}

// halt stops the archiver and waits, until ctx ends, for its pass to end. The
// pass ends at its next safe point: a copy or a reserve half written is
// removed, and a recorded file is still deleted.
func (r *archiver) halt(ctx context.Context) (ended bool) {
	if r == nil {
		return true
	}
	r.halted.Do(func() {
		r.cancel()
		close(r.stop)
	})
	select {
	case <-r.done:
		return true
	case <-ctx.Done():
		return false
	}
}

// closed reports whether the archiver goroutine has returned (or never ran).
func (r *archiver) closed() bool {
	if r == nil {
		return true
	}
	select {
	case <-r.done:
		return true
	default:
		return false
	}
}

// pass archives what is waiting, keeps the reserve, then evicts.
func (r *archiver) pass() {
	if err := r.log.checkOwner(); err != nil {
		return
	}
	r.check()
	// A failed listing skips only the archiving: eviction lists again, and
	// the reserve and the disks need no list.
	found, err := r.files(listWhole)
	if err != nil {
		slog.Error("listing security log files; archived at the next pass", "error", err)
	} else {
		r.prune(found.Files)
		r.judge(found)
		if !slices.ContainsFunc(found.Files, func(f securitylog.File) bool { return f.Dir == r.live }) {
			r.works() // no file is left whose copy failed
		}
	}
	for _, f := range found.Files {
		if r.ctx.Err() != nil || r.log.checkOwner() != nil {
			return
		}
		if f.Dir != r.live {
			continue
		}
		if err := r.archive(f); err != nil {
			if r.ctx.Err() != nil {
				return
			}
			// note has already said that the archive is away.
			if !errors.Is(err, securitylog.ErrAway) {
				slog.Error("archiving security log files; retried at the next pass", "file", f.Name, "error", err)
			}
			break
		}
	}
	if r.log.checkOwner() != nil {
		return
	}
	r.keepReserve()
	if r.log.evict && r.log.checkOwner() == nil {
		r.trim()
	}
	if r.ctx.Err() == nil {
		r.measure()
	}
}

// archive gives f its turn and returns an error only when the pass must end.
func (r *archiver) archive(f securitylog.File) error {
	p, rests, err := r.begin(f)
	if rests {
		return nil
	}
	if err == nil {
		err = r.attempt(f, p)
	}
	return r.decide(f, p, err)
}

// attempt takes f as far as it can go: a copy, its receipt, then the deletion of
// f. No step reads or writes while f cannot be deleted, so a file that somebody
// holds costs no receipt at any start.
func (r *archiver) attempt(f securitylog.File, p *recorded) error {
	if err := r.log.checkOwner(); err != nil {
		return err
	}
	if p.state == fileRecorded && r.copied(p) {
		if done, err := r.retry(f, p); done || err != nil {
			return err
		}
	}
	// Only a file that changes its form can stay in the log folder.
	moves := f.Packed || r.plain
	var e placed
	where := placeLive
	if r.takes(moves) {
		var copied bool
		var err error
		e, copied, err = r.deliver(f)
		switch {
		case copied:
			where = placeArchive
			r.works()
		case err == nil, errors.Is(err, errArchiveFull), errors.Is(err, errNameTaken) && !moves:
		default:
			return fmt.Errorf("%w: %w", errStore, err)
		}
	}
	if where == placeLive {
		if moves {
			return nil
		}
		if err := deletable(f); err != nil {
			return err
		}
		var err error
		e, err = pack(r.ctx, f.Path(), r.live, unboundedArchive)
		if err != nil {
			return err
		}
	}
	// The file can have been opened while it was copied.
	if err := securitylog.Deletable(f.Path()); err != nil {
		return fmt.Errorf("%w: %w", errUndeleted, err)
	}
	e.Kind, e.File, e.Target = KindArchived, f.Plain(), where
	if err := r.record(e.Event); err != nil {
		return fmt.Errorf("%w: %w", errReceipt, err)
	}
	p.state, p.copy, p.stored, p.archived, p.digest = fileRecorded, r.copyName(f), e.file, where == placeArchive, e.Digest
	fault.CrashPoint("audit-archive-before-delete")
	return r.release(f, p)
}

// record writes e through the writer and waits until it is synced. The
// wait is not cancelled by halt: a record the writer already took is
// written, so the deletion it announces must follow.
func (r *archiver) record(e Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), recordWait)
	defer cancel()
	return r.log.commitReceipt(ctx, e)
}

// room is how many bytes a copy may take in the archive: any size while the
// log evicts or no bound is set, else the archive's free room plus what the
// name being replaced already holds, since a previous pass may have
// published the destination before recording it.
func (r *archiver) room(occupied int64) int64 {
	if r.log.evict || r.budget <= 0 {
		return unboundedArchive
	}
	return max(0, r.budget-r.stored.Load()) + occupied
}
