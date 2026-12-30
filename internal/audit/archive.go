// The archiver: one goroutine beside the writer. After each rotation, and
// every archiveCheck, it compresses each rotated file in the active folder
// into the archive folder (or, while that folder fails, into the active
// folder), records audit.archived through the writer and only then deletes
// the original (attempt.go); it moves files compressed in the active folder once the
// archive works again. Under FullEvict it then keeps both folders within
// their bounds and the disks above their free-space threshold by evicting
// the oldest files, each recorded first (evict.go), and it keeps the reserve
// file. It never runs on the request path and never holds the writer: its
// records queue like any other caller's.

package audit

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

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
	checked  bool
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

// quit forbids new archive operations, without waiting. The pass in progress ends
// at its next safe point: a copy or a reserve half written is removed, and a
// recorded file is still deleted.
func (r *archiver) quit() {
	if r == nil {
		return
	}
	r.halted.Do(func() {
		r.cancel()
		close(r.stop)
	})
}

// wait returns once the archiver has ended.
func (r *archiver) wait() {
	if r != nil {
		<-r.done
	}
}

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
	if r.ctx.Err() != nil || r.log.checkOwner() != nil {
		return
	}
	if r.checked {
		r.checked = false
	} else {
		r.check()
		if r.ctx.Err() != nil {
			return
		}
	}
	found, listErr := r.files(func(active string, archive folder) (Listing, error) {
		return listWholeContext(r.ctx, active, archive)
	})
	if r.ctx.Err() != nil {
		return
	}
	if listErr != nil {
		diagnose(slog.LevelError, "listing security log files; archived at the next pass", "error", listErr)
	} else {
		r.prune(found.Files)
		r.judge(found)
		if r.ctx.Err() != nil {
			return
		}
		if !slices.ContainsFunc(found.Files, func(f securitylog.File) bool { return f.Dir == r.live }) {
			r.works()
		}
	}
	archived := false
	for _, f := range found.Files {
		if r.ctx.Err() != nil || r.log.checkOwner() != nil {
			return
		}
		if f.Dir != r.live {
			continue
		}
		archived = true
		if err := r.archive(f); err != nil {
			if r.ctx.Err() != nil {
				return
			}
			if !errors.Is(err, securitylog.ErrAway) {
				diagnose(slog.LevelError, "archiving security log files; retried at the next pass", "file", f.Name, "error", err)
			}
			break
		}
	}
	if r.ctx.Err() != nil || r.log.checkOwner() != nil {
		return
	}
	r.keepReserve()
	if r.ctx.Err() != nil {
		return
	}
	if r.log.evict && r.log.checkOwner() == nil {
		if listErr == nil && !archived {
			r.trimListed(&found)
		} else {
			r.trimListed(nil)
		}
	}
	if r.ctx.Err() == nil {
		r.measure()
	}
}
