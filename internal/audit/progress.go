// The clock of the log's queue: how long the oldest record that the writer still
// owes has waited without progress. A disk that blocks the writer is seen here,
// because the clock runs outside the writer and waits for no file operation.

package audit

import (
	"slices"
	"sync"
	"time"
)

// progress lists the records of the queue in its order, up to those of the batch
// that the writer has. The log's own summary or checkpoint is among them while its
// write runs, a record of the archiver never.
type progress struct {
	// mu is held during no file operation, and nothing else is locked under it.
	mu        sync.Mutex
	entries   []*auditEntry
	advanced  time.Time // when a saved batch last held the oldest entry
	gathering bool      // the writer waits for more records before it writes
}

// submit queues entry and lists it in one step, so both have one order. The entry
// holds one of the queue's places, so the send cannot block.
func (p *progress) submit(queue chan<- *auditEntry, entry *auditEntry) {
	p.mu.Lock()
	defer p.mu.Unlock()
	queue <- entry
	p.list(entry)
}

// list appends entry; mu is held.
func (p *progress) list(entry *auditEntry) {
	entry.queued = time.Now()
	p.entries = append(p.entries, entry)
}

// settle ends the wait of a batch that the writer has answered. Only a saved batch
// with the oldest entry is progress for the records behind it.
func (p *progress) settle(batch []*auditEntry, saved bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune()
	for _, entry := range batch {
		entry.settled = true
	}
	if saved && len(p.entries) > 0 && p.entries[0].settled {
		p.advanced = time.Now()
	}
	p.prune()
}

// gather sets whether the writer waits for more records on purpose.
func (p *progress) gather(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.gathering = on
}

// stalled reports that the oldest entry had no progress for limit; 0 sets none.
func (p *progress) stalled(limit time.Duration) bool {
	if limit <= 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune()
	if len(p.entries) == 0 || p.gathering {
		return false
	}
	since := p.entries[0].queued
	if p.advanced.After(since) {
		since = p.advanced
	}
	return time.Since(since) >= limit
}

// prune drops the entries at the front that wait for nothing any more; mu is held.
func (p *progress) prune() {
	waiting := slices.IndexFunc(p.entries, func(entry *auditEntry) bool {
		return !entry.settled && entry.state.Load() != entryWithdrawn
	})
	if waiting < 0 {
		waiting = len(p.entries)
	}
	p.entries = slices.Delete(p.entries, 0, waiting)
}

// writeOwn writes a record that the log makes itself, and lists it meanwhile: a
// blocked disk is seen without requests too.
func (a *AuditLog) writeOwn(entry *auditEntry, scope batchScope) error {
	a.progress.mu.Lock()
	a.progress.list(entry)
	a.progress.mu.Unlock()
	batch := []*auditEntry{entry}
	err := a.write(batch, scope)
	a.progress.settle(batch, err == nil)
	return err
}
