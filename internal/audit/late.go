// Records of transitions that the writer had taken when their Commit stopped
// waiting: each may still reach the file, so no lookup may call it absent.

package audit

import (
	"errors"
	"slices"
	"sync"
)

// errUnsettled refuses a lookup of a record that the writer still holds.
var errUnsettled = errors.New("the audit log is still writing the record")

// lateEntries holds the entries that the writer has not answered. Only a
// Commit of a transition's record that timed out adds one, never a request.
type lateEntries struct {
	mu      sync.Mutex
	entries []*auditEntry
}

func (l *lateEntries) add(entry *auditEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drop()
	l.entries = append(l.entries, entry)
}

// drop forgets the entries that the writer has answered since; mu is held.
func (l *lateEntries) drop() {
	l.entries = slices.DeleteFunc(l.entries, func(entry *auditEntry) bool { return len(entry.done) > 0 })
}

// holds reports whether the writer still holds a record that wanted selects. It
// never waits, as a stalled disk would hold the caller's locks too.
func (l *lateEntries) holds(wanted map[string]TransitionMatch) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drop()
	return slices.ContainsFunc(l.entries, func(entry *auditEntry) bool {
		match, found := wanted[entry.event.Transition]
		return found && match.Kind == entry.event.Kind
	})
}
