// Outcomes after a crash. A clean stop ends the active file with
// audit.closed. A start that finds another last record looks back over the
// records written within window of that last one (the longest a request can
// live) and writes request.outcome_unknown for each admission there without
// an outcome, then audit.reconciled with their count, so a reader need not
// infer them by joining records (PostgreSQL marks the transactions a crash
// interrupted as aborted).

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// closedKind is the last record of a log stopped cleanly.
const closedKind = "audit.closed"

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
}

// unfinished returns, in file order, the admissions in path's first end
// bytes written within window of its last record that have no outcome
// (forwarded, rejected or already marked unknown), how many complete lines
// did not decode, and whether the file ended with audit.closed and its chain
// record. An empty file counts as closed.
func unfinished(path string, end int64, window time.Duration) ([]scanned, int, bool, error) {
	// #nosec G304 -- a file in the configured audit folder
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, false, err
	}
	defer file.Close()
	if closed, err := closedTail(file, end); err != nil || closed {
		return nil, 0, closed, err
	}
	var records []scanned
	unreadable := 0
	reader := bufio.NewReaderSize(io.LimitReader(file, end), MaxRecordBytes)
	for {
		line, err := reader.ReadSlice('\n')
		if len(line) > 0 && err == nil {
			var r scanned
			if json.Unmarshal(bytes.TrimSpace(line), &r) != nil {
				unreadable++
				continue
			}
			records = append(records, r)
		}
		if err == io.EOF {
			break
		}
		if err != nil && err != bufio.ErrBufferFull {
			return nil, 0, false, err
		}
	}
	// The chain record that seals the last batch follows audit.closed.
	last := len(records) - 1
	for last >= 0 && records[last].Kind == KindChain {
		last--
	}
	if last < 0 || records[last].Kind == closedKind {
		return nil, unreadable, true, nil
	}
	cutoff := records[len(records)-1].Time.Add(-window)
	open := map[string]int{}
	var admitted []scanned
	for _, r := range records {
		if r.Time.Before(cutoff) || r.RequestID == "" {
			continue
		}
		switch r.Kind {
		case RequestAdmitted:
			open[r.RequestID] = len(admitted)
			admitted = append(admitted, r)
		case RequestForwarded, RequestRejected, RequestUnknown:
			if i, ok := open[r.RequestID]; ok {
				admitted[i].RequestID = ""
				delete(open, r.RequestID)
			}
		}
	}
	var pending []scanned
	for _, r := range admitted {
		if r.RequestID != "" {
			pending = append(pending, r)
		}
	}
	return pending, unreadable, false, nil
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
		var r struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal(bytes.TrimSpace(line), &r) != nil {
			return false, nil
		}
		if r.Kind == KindChain {
			continue
		}
		return r.Kind == closedKind, nil
	}
	return false, nil
}

// Recovery work survives a storage outage instead of entering the lossy queue.
func (a *AuditLog) reconcile(incomplete int64) error {
	end := a.size
	if incomplete >= 0 {
		entry := &auditEntry{event: a.stamp(Event{Kind: KindRecovered, File: filepath.Base(a.path), Offset: incomplete})}
		a.startup = append(a.startup, entry)
	}
	if a.outcomeWindow <= 0 {
		return a.flushStartup()
	}
	pending, unreadable, closed, err := unfinished(a.path, end, a.outcomeWindow)
	if err != nil {
		return err
	}
	if !closed {
		for _, r := range pending {
			event := Event{Kind: RequestUnknown, RequestID: r.RequestID, Decision: "unknown", Operation: r.Operation, API: r.API,
				Subject: r.Subject, Method: r.Method, Path: r.Path, ClientAddress: r.ClientAddress, Reason: "unclean_stop"}
			a.startup = append(a.startup, &auditEntry{event: a.stamp(event)})
		}
		counts := map[string]uint64{"outcome_unknown": uint64(len(pending))}
		if unreadable > 0 {
			counts["unreadable"] = uint64(unreadable)
		}
		entry := &auditEntry{event: a.stamp(Event{Kind: "audit.reconciled", Counts: counts})}
		a.startup = append(a.startup, entry)
	}
	return a.flushStartup()
}

func (a *AuditLog) flushStartup() error {
	for batch := range slices.Chunk(a.startup, BatchSize) {
		if err := a.writeBatch(batch, internalBatch); err != nil {
			return err
		}
		clear(batch)
		a.startup = a.startup[len(batch):]
	}
	a.startup = nil
	return nil
}

func (a *AuditLog) retryStartup() {
	if len(a.startup) == 0 {
		return
	}
	if err := a.flushStartup(); err != nil {
		return
	}
	a.moveHealth(healthFull, healthWriting)
}
