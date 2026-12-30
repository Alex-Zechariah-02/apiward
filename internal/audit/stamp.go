// Privacy and size limits applied before an event enters the queue.

package audit

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// stamp sets the schema and time of e and bounds its client-controlled
// strings; the writer numbers it (seal) as it writes it.
func (a *AuditLog) stamp(e Event) Event { return a.stampAt(e, time.Now().UTC()) }

func (a *AuditLog) stampAt(e Event, at time.Time) Event {
	e.Schema = EventSchema
	e.Time = at
	if e.ClientAddress != "" && a.privacy.Mode != "" {
		e.ClientAddress = a.privacy.address(e.ClientAddress)
	}
	// The list is the caller's: mask a copy.
	e.Addresses = slices.Clone(e.Addresses)
	for i := range e.Addresses {
		e.Addresses[i].Address = a.privacy.address(e.Addresses[i].Address)
	}
	e.Bound()
	// A substring can retain the complete request target's backing storage.
	e.Method, e.Path, e.ForwardedPath = strings.Clone(e.Method), strings.Clone(e.Path), strings.Clone(e.ForwardedPath)
	return e
}

// Bound cuts the method and the paths of e, which any client chooses, to the length a
// record keeps, and notes the cut of a path.
func (e *Event) Bound() {
	// The method is cut silently: Truncated (path_truncated) is the path's.
	e.Method = Cut(e.Method, MaxLoggedMethod)
	if len(e.Path) > MaxLoggedPath {
		e.Path = Cut(e.Path, MaxLoggedPath)
		e.Truncated = true
	}
	if len(e.ForwardedPath) > MaxLoggedPath {
		e.ForwardedPath = Cut(e.ForwardedPath, MaxLoggedPath)
		e.Truncated = true
	}
}

// PathCut reports whether the cut that a record notes may be its path's: a
// cut text ends within one character of the bound.
func (e *Event) PathCut() bool {
	const whole = MaxLoggedPath - utf8.UTFMax
	return e.Truncated && (len(e.Path) > whole || len(e.ForwardedPath) <= whole)
}

// Cut returns text's first bound bytes, fewer when the bound falls inside a
// UTF-8 sequence, so a stored copy and every view of it hold the same text.
func Cut(text string, bound int) string {
	if len(text) <= bound {
		return text
	}
	for bound > 0 && !utf8.RuneStart(text[bound]) {
		bound--
	}
	return text[:bound]
}
