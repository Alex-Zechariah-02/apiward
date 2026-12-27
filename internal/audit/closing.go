// The writer's last work: what is still owed, then the closing batch (the signed
// checkpoint, audit.closed and their chain record), then the file. Only an end
// that leaves nothing open gets audit.closed, since the next start trusts it.

package audit

import "time"

// finish runs on the writer once nothing can be queued any more.
func (a *AuditLog) finish() {
	d := &a.drain
	if err := a.settleOwed(); err != nil {
		d.fail(StepRecords, err)
	} else {
		d.enter(StepClosing)
		if err := a.writeClosing(d.by); err != nil {
			d.fail(StepClosing, err)
		}
	}
	d.enter(StepFile)
	if a.file == nil {
		return
	}
	if err := a.closeFile(); err != nil {
		d.fail(StepFile, err)
	}
}

// settleOwed writes the last summary, the startup records and the loss count
// still owed, and returns why the log cannot end cleanly, or nil.
func (a *AuditLog) settleOwed() error {
	a.retryHealth() // now, not at the next tick
	a.writeSummary()
	if a.owed() {
		if err := a.flushStartup(internalBatch); err != nil {
			return err
		}
	}
	if a.lost.Load() > 0 {
		if err := a.write(nil, internalBatch); err != nil {
			return err
		}
	}
	switch a.currentHealth() {
	case healthWriting:
	case healthFull:
		return errStorageFull
	case healthNoSpace:
		return errNoSpace
	case healthDown:
		return errDown
	case healthFailed:
		return errAuditFailed
	}
	return a.unsettled()
}

// writeClosing writes the closing batch, whose first write must begin before by.
func (a *AuditLog) writeClosing(by time.Time) error {
	if !time.Now().Before(by) {
		return errLate
	}
	batch := make([]*auditEntry, 0, 2)
	if a.signer != nil {
		e, ok := a.checkpoint(a.head)
		if !ok {
			return errUnsigned
		}
		batch = append(batch, &auditEntry{event: e})
	}
	batch = append(batch, &auditEntry{event: a.stamp(Event{Kind: KindClosed})})
	// Signing takes time, in which a record can be refused.
	if err := a.unsettled(); err != nil {
		return err
	}
	a.startBy = by
	return a.writeBatch(batch, internalBatch)
}

// owed reports whether startup or repair records are not written yet.
func (a *AuditLog) owed() bool { return a.repair != nil || len(a.startup) > 0 }
