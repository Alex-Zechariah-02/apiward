// Outstanding work and the obligations a loss count cannot settle.

package audit

// mandatory reports whether losing the entry prevents a clean end.
func (e *auditEntry) mandatory() bool { return e.owed || !counted(e.event.Kind) }

// Unconfirmed returns the number of accepted events not yet written and
// synced, and the count of refused events not yet in the file.
func (a *AuditLog) Unconfirmed() (events, lost uint64) {
	// written first: accepted only grows and never trails it, so the
	// difference cannot wrap below zero.
	written := a.written.Load()
	return a.accepted.Load() - written, a.lost.Load()
}
