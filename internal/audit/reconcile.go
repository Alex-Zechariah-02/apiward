// Outcomes after a crash. A clean stop ends the active file with
// audit.closed. A start that finds another last record looks back over the
// records written within window of that last one (the longest a request can
// live) and writes request.outcome_unknown for each admission there without
// an outcome, then audit.reconciled with their count, so a reader need not
// infer them by joining records (PostgreSQL marks the transactions a crash
// interrupted as aborted).

package audit

import (
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// scanned is what reconciliation reads of one record.
type scanned struct {
	RequestID     string  `json:"request_id"`
	Operation     string  `json:"operation"`
	API           string  `json:"api"`
	Subject       string  `json:"subject"`
	Method        string  `json:"method"`
	Path          string  `json:"path"`
	ClientAddress string  `json:"client_address"`
	Generation    string  `json:"generation"`
	Revision      int64   `json:"revision"`
	Overrides     []int64 `json:"overrides"`
	Stages        stages  `json:"stages"`
}

// findOwed notes the records that the start owes. They survive a storage outage
// instead of entering the lossy queue. An error leaves none of them, so a later
// attempt finds them all. files are the rotated ones, those of the archive folder own
// included.
func (a *AuditLog) findOwed(incomplete int64, own *securitylog.Archive, files ...securitylog.File) error {
	var repair *auditEntry
	if incomplete >= 0 {
		repair = &auditEntry{event: a.stamp(tornRecord(filepath.Base(a.path), incomplete))}
	}
	doubtful, err := contested(a.file, a.path, a.size)
	if err != nil {
		return err
	}
	found := lastRun{closed: true}
	if a.outcomeWindow > 0 {
		look := unfinished
		if doubtful {
			look = lookBack // a clean stop that the conflict takes out of the log is none
		}
		if found, err = a.unfinishedOwn(look, own, files); err != nil {
			return err
		}
	}
	a.repair = repair
	a.opening.contested = doubtful || found.contested
	if !found.closed {
		for _, r := range found.pending {
			event := Event{Kind: RequestUnknown, RequestID: r.RequestID, Decision: DecisionUnknown, Operation: r.Operation, API: r.API,
				Subject: r.Subject, Method: r.Method, Path: r.Path, Reason: "unclean_stop",
				Generation: r.Generation, Revision: r.Revision, Overrides: r.Overrides, Stages: r.Stages}
			event = a.stamp(event)
			event.ClientAddress = r.ClientAddress // masked when it was admitted
			a.startup = append(a.startup, &auditEntry{event: event})
		}
		counts := map[string]uint64{"outcome_unknown": uint64(len(found.pending))}
		if found.unreadable > 0 {
			counts["unreadable"] = uint64(found.unreadable)
		}
		entry := &auditEntry{event: a.stamp(Event{Kind: KindReconciled, Counts: counts})}
		a.startup = append(a.startup, entry)
	}
	return nil
}

// lookup is how a start reads the end of the log: unfinished or lookBack.
type lookup func(io.ReaderAt, string, int64, time.Duration, *securitylog.Archive, ...securitylog.File) (lastRun, error)

// unfinishedOwn is look for files, which are listed and read once more when
// the archive folder own does not open: no later start looks back past a clean stop.
// When it still does not, no rotated file counts, as in startFiles.
func (a *AuditLog) unfinishedOwn(look lookup, own *securitylog.Archive, files []securitylog.File) (lastRun, error) {
	found, err := look(a.file, a.path, a.size, a.outcomeWindow, own, files...)
	if !errors.Is(err, securitylog.ErrAway) {
		return found, err
	}
	diagnose(slog.LevelWarn, "audit archive folder gone during the start: its files are listed and read once more", "archive", own.Dir, "error", err)
	again, listing := a.relist(a.path, own, listWhole)
	if listing != nil {
		return lastRun{}, listing
	}
	if again.Unlisted == nil {
		found, err = look(a.file, a.path, a.size, a.outcomeWindow, own, again.Files...)
	}
	if errors.Is(err, securitylog.ErrAway) {
		diagnose(slog.LevelError, "audit archive folder still gone: the start reconciliation reads the active file only", "archive", own.Dir, "error", err)
		return look(a.file, a.path, a.size, a.outcomeWindow, nil)
	}
	return found, err
}

// RecordStartup hands over records of the gateway's own start. They are saved in this
// order and before any record of the queue that comes later; until then the log counts
// as failed. The channel closes once they are saved.
func (a *AuditLog) RecordStartup(events ...Event) <-chan struct{} {
	o := &a.opening
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, e := range events {
		o.handed = append(o.handed, &auditEntry{event: a.stamp(e)})
	}
	o.owed.Add(int64(len(events)))
	if o.saved == nil {
		o.saved = make(chan struct{})
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
	return o.saved
}

// takeHanded puts the records that RecordStartup handed over behind the others owed.
func (a *AuditLog) takeHanded() {
	a.opening.mu.Lock()
	a.startup = append(a.startup, a.opening.handed...)
	a.opening.handed = nil
	a.opening.mu.Unlock()
	a.owe()
}

// owe publishes how many records the start still owes, and that all are saved.
func (a *AuditLog) owe() {
	o := &a.opening
	o.mu.Lock()
	defer o.mu.Unlock()
	owed := len(a.startup) + len(o.handed)
	if a.repair != nil {
		owed++
	}
	o.owed.Store(int64(owed))
	if owed == 0 && o.saved != nil {
		close(o.saved)
		o.saved = nil
	}
}

func (a *AuditLog) flushStartup(scope batchScope) error {
	a.takeHanded()
	if a.repair != nil {
		// Alone: it skips the rotation, so what passes the size bound stays small.
		if err := a.writeBatch(nil, scope); err != nil {
			return err
		}
	}
	for batch := range slices.Chunk(a.startup, BatchSize) {
		if err := a.writeBatch(batch, scope); err != nil {
			return err
		}
	}
	a.startup = nil
	return nil
}

func (a *AuditLog) retryStartup() {
	a.takeHanded()
	if !a.owed() {
		return
	}
	if err := a.flushStartup(startupBatch); err != nil {
		return
	}
	a.moveHealth(healthFull, healthWriting)
}

// chainBytes is more than one chain record takes.
const chainBytes = 512

// flushOwed writes the startup records that a full log owes before receipt. It
// first closes a file that would pass what a compressed file's header may state.
func (a *AuditLog) flushOwed(receipt *auditEntry) error {
	end := a.size + chainBytes // the receipt's own batch
	for batch := range slices.Chunk(append(slices.Clone(a.startup), receipt), BatchSize) {
		end += int64(len(a.encode(nil, a.lost.Load(), batch))) + chainBytes
	}
	due := len(a.startup) > 0 || end <= max(a.maxBytes, a.floor)+receiptRoom
	if due && end > receiptBound(MaxAuditBytes) {
		if err := a.closeFull(); err != nil {
			return err
		}
	}
	return a.flushStartup(owedBatch)
}
