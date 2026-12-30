// Encoding a batch: numbering each record in file order and bounding its
// size, so recovery always finds the start of the last record.

package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
)

// A prepared batch borrows the writer's scratch space until sync or discard.
type prepared struct {
	boot       string
	seq        uint64
	head       [sha256.Size]byte
	end        int64
	checkpoint *Checkpoint
	data       []byte
	err        error
}

// encode measures the event lines for the startup receipt budget.
func (a *AuditLog) encode(buffer []byte, lost uint64, batch []*auditEntry) []byte {
	p := prepared{boot: a.boot, seq: a.seq, data: buffer}
	p.events(a, lost, batch)
	return p.data
}

func (a *AuditLog) prepare(buffer []byte, lost uint64, batch []*auditEntry) prepared {
	p := prepared{boot: a.boot, seq: a.seq, data: buffer}
	p.events(a, lost, batch)
	if p.err != nil {
		return p
	}
	_, boundary := bounds(batch)
	// A refused first write leaves the rotated file in need of its anchor.
	anchors := a.marker != "" && a.head != [sha256.Size]byte{}
	if p.checkpoint == nil && a.fresh && (boundary || anchors) {
		if e, ok := a.checkpoint(a.head); ok {
			p.appendEvent(e)
			p.checkpoint = a.checkpointFrom(e)
		}
	}
	p.chain(a)
	// The terminator belongs to the previous run, outside the new chain.
	if a.repair != nil && !boundary {
		p.data = append([]byte{'\n'}, p.data...)
	}
	p.end = a.size + int64(len(p.data))
	return p
}

// bounds reports a batch of the records that name replaced files, and the file that
// the first one names. They come before all other records of a replacement file.
func bounds(batch []*auditEntry) (file string, ok bool) {
	if len(batch) == 0 {
		return "", false
	}
	first := &batch[0].event
	return first.File, replacement(first.Kind, first.Reason)
}

func (p *prepared) events(a *AuditLog, lost uint64, batch []*auditEntry) {
	replaced, boundary := bounds(batch)
	// Without a file in doubt, only the marker names the file before this one.
	if a.marker != "" && (!boundary || replaced == "") {
		p.appendEvent(a.stamp(Event{Kind: KindRotated, File: a.marker}))
	}
	if a.repair != nil && !boundary {
		p.appendEvent(a.repair.event)
	}
	if lost > 0 {
		p.appendEvent(a.stamp(Event{Kind: KindLoss, Lost: lost}))
	}
	for _, entry := range batch {
		e := entry.event
		if e.Kind == KindCheckpoint {
			// Startup work can commit between signing and submission.
			if e.Digest != hex.EncodeToString(a.head[:]) {
				var ok bool
				e, ok = a.checkpoint(a.head)
				if !ok {
					p.err = errUnsigned
					return
				}
			}
			p.checkpoint = a.checkpointFrom(e)
		}
		p.appendEvent(e)
		if p.err != nil {
			return
		}
	}
}

// keptBatchBytes bounds the batch memory the writer keeps for reuse: about
// 128 ordinary records.
const keptBatchBytes = 256 << 10

// appendEvent numbers e and appends it as one JSON line (appendRecord: no
// reflection, no copy). A record that would exceed MaxRecordBytes, which
// recovery relies on, is replaced by an audit.unwritable record that keeps
// its identity and decision and says why.
func (p *prepared) appendEvent(e Event) {
	p.seal(&e)
	start := len(p.data)
	p.data = append(appendRecord(p.data, &e), '\n')
	size := len(p.data) - start
	if size <= MaxRecordBytes {
		return
	}
	substitute := Event{Schema: e.Schema, ID: e.ID, Time: e.Time, Seq: e.Seq, Kind: KindUnwritable, RequestID: e.RequestID,
		Stage: e.Stage, Decision: e.Decision, Status: e.Status, Reason: "too_large", Target: e.Kind, Bytes: int64(size)}
	p.data = append(appendRecord(p.data[:start], &substitute), '\n')
	if len(p.data)-start > MaxRecordBytes || e.Kind == KindCheckpoint {
		p.err = fmt.Errorf("%w: record cannot fit in %d bytes", errAuditFailed, MaxRecordBytes)
		return
	}
	diagnose(slog.LevelError, "audit record replaced", "kind", e.Kind, "request_id", e.RequestID, "reason", "too_large", "bytes", size)
}
