// Outcomes after a crash. A clean stop ends the active file with
// audit.closed. A start that finds another last record looks back over the
// records written within window of that last one (the longest a request can
// live) and writes request.outcome_unknown for each admission there without
// an outcome, then audit.reconciled with their count, so a reader need not
// infer them by joining records (PostgreSQL marks the transactions a crash
// interrupted as aborted).

package audit

import (
	"bytes"
	"encoding/json"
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
	Kind          string    `json:"kind"`
	Time          time.Time `json:"time"`
	RequestID     string    `json:"request_id"`
	Operation     string    `json:"operation"`
	API           string    `json:"api"`
	Subject       string    `json:"subject"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	ClientAddress string    `json:"client_address"`
	Generation    string    `json:"generation"`
	Revision      int64     `json:"revision"`
	Overrides     []int64   `json:"overrides"`
	Stages        stages    `json:"stages"`
}

// closedTail checks whether file's first end bytes are empty or end with
// audit.closed (followed only by audit.chain records), reading at most two
// record windows from the tail so a clean stop skips decoding the file.
func closedTail(file io.ReaderAt, end int64) (bool, error) {
	if end <= 0 {
		return true, nil
	}
	start := max(int64(0), end-2*MaxRecordBytes)
	tail := make([]byte, end-start)
	if err := readAt(file, tail, start); err != nil {
		return false, err
	}
	if start > 0 {
		cut := bytes.IndexByte(tail, '\n')
		if cut < 0 {
			return false, nil
		}
		tail = tail[cut+1:]
	}
	for len(tail) > 0 {
		tail = bytes.TrimRight(tail, "\r\n")
		if len(tail) == 0 {
			break
		}
		var line []byte
		if cut := bytes.LastIndexByte(tail, '\n'); cut >= 0 {
			line, tail = tail[cut+1:], tail[:cut]
		} else {
			line, tail = tail, nil
		}
		kind, ok := recordKind(line)
		if !ok {
			return false, nil
		}
		if kind == KindChain {
			continue
		}
		return kind == KindClosed, nil
	}
	return false, nil
}

// recordKind reads the kind of one security log line; ok is false for a line
// that is not a JSON object, which a log closed cleanly never ends with.
func recordKind(line []byte) (string, bool) {
	var r struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &r) != nil {
		return "", false
	}
	return r.Kind, true
}

// Recovery work survives a storage outage instead of entering the lossy queue.
// files are the rotated ones, those of the archive folder own included.
func (a *AuditLog) reconcile(incomplete int64, own *securitylog.Archive, files ...securitylog.File) error {
	end := a.size
	if incomplete >= 0 {
		a.repair = &auditEntry{event: a.stamp(tornRecord(filepath.Base(a.path), incomplete))}
	}
	if a.outcomeWindow <= 0 {
		return a.flushStartup(internalBatch)
	}
	pending, unreadable, closed, err := a.unfinishedOwn(end, own, files)
	if err != nil {
		return err
	}
	if !closed {
		for _, r := range pending {
			event := Event{Kind: RequestUnknown, RequestID: r.RequestID, Decision: DecisionUnknown, Operation: r.Operation, API: r.API,
				Subject: r.Subject, Method: r.Method, Path: r.Path, ClientAddress: r.ClientAddress, Reason: "unclean_stop",
				Generation: r.Generation, Revision: r.Revision, Overrides: r.Overrides, Stages: r.Stages}
			a.startup = append(a.startup, &auditEntry{event: a.stamp(event)})
		}
		counts := map[string]uint64{"outcome_unknown": uint64(len(pending))}
		if unreadable > 0 {
			counts["unreadable"] = uint64(unreadable)
		}
		entry := &auditEntry{event: a.stamp(Event{Kind: "audit.reconciled", Counts: counts})}
		a.startup = append(a.startup, entry)
	}
	return a.flushStartup(internalBatch)
}

// unfinishedOwn is unfinished for files, which are listed and read once more when
// the archive folder own does not open: no later start looks back past a clean stop.
// When it still does not, no rotated file counts, as in startFiles.
func (a *AuditLog) unfinishedOwn(end int64, own *securitylog.Archive, files []securitylog.File) (pending []scanned, unreadable int, closed bool, err error) {
	pending, unreadable, closed, err = unfinished(a.file, a.path, end, a.outcomeWindow, own, files...)
	if !errors.Is(err, securitylog.ErrAway) {
		return pending, unreadable, closed, err
	}
	slog.Warn("audit archive folder gone during the start: its files are listed and read once more", "archive", own.Dir, "error", err)
	found, listing := listOwn(a.path, own, listWhole)
	if listing != nil {
		return nil, 0, false, listing
	}
	if found.Unlisted == nil {
		pending, unreadable, closed, err = unfinished(a.file, a.path, end, a.outcomeWindow, own, found.Files...)
	}
	if errors.Is(err, securitylog.ErrAway) {
		slog.Error("audit archive folder still gone: the start reconciliation reads the active file only", "archive", own.Dir, "error", err)
		return unfinished(a.file, a.path, end, a.outcomeWindow, nil)
	}
	return pending, unreadable, closed, err
}

func (a *AuditLog) flushStartup(scope batchScope) error {
	if a.repair != nil {
		// Alone: it skips the rotation, so what passes the size bound stays small.
		if err := a.writeBatch(nil, scope); err != nil {
			return err
		}
	}
	for len(a.startup) > 0 {
		count := min(len(a.startup), BatchSize)
		batch := a.startup[:count]
		if err := a.writeBatch(batch, scope); err != nil {
			return err
		}
		clear(batch)
		a.startup = a.startup[count:]
	}
	a.startup = nil
	return nil
}

func (a *AuditLog) retryStartup() {
	if a.repair == nil && len(a.startup) == 0 {
		return
	}
	if err := a.flushStartup(internalBatch); err != nil {
		return
	}
	a.moveHealth(healthFull, healthWriting)
}

// chainBytes is more than one chain record takes.
const chainBytes = 512

// flushOwed writes the startup records that a full log owes before receipt. It
// first closes a file that would pass what a compressed file's header may state.
func (a *AuditLog) flushOwed(receipt *auditEntry) error {
	mark := a.seq
	end := a.size + chainBytes // the receipt's own batch
	for batch := range slices.Chunk(append(slices.Clone(a.startup), receipt), BatchSize) {
		end += int64(len(a.encode(nil, a.lost.Load(), batch))) + chainBytes
	}
	a.seq = mark
	due := len(a.startup) > 0 || end <= max(a.maxBytes, a.floor)+receiptRoom
	if due && end > receiptBound(MaxAuditBytes) {
		if err := a.closeFull(); err != nil {
			return err
		}
	}
	return a.flushStartup(owedBatch)
}
