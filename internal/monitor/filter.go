// The request filters the security-log search and the live request list
// share: one validated set of values and one match.

package monitor

import (
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Filter holds the request filters a list applies; an empty filter matches
// all. The fields stay unexported so a caller cannot build an unvalidated
// Filter.
type Filter struct {
	ref, subject, operation, decision string
}

// ParseFilter reads the ref, subject, operation and decision filters get
// returns, lower-cases the reference (request references are written in
// lower case) and returns the name of the first invalid filter, or "".
func ParseFilter(get func(name string) string) (Filter, string) {
	f := Filter{ref: strings.ToLower(get(filterRef)), subject: get(filterSubject), operation: get(filterOperation), decision: get(filterDecision)}
	// No record holds a longer value, so a longer filter could match nothing.
	if len(f.ref) > policy.MaxIDLength {
		return f, filterRef
	}
	if len(f.subject) > policy.MaxSubjectLength {
		return f, filterSubject
	}
	if len(f.operation) > policy.MaxIDLength {
		return f, filterOperation
	}
	if f.decision != "" && !ValidDecision(f.decision) {
		return f, filterDecision
	}
	return f, ""
}

// Match reports whether a request's ref, subject, operation and decision
// pass every filter.
func (f Filter) Match(ref, subject, operation, decision string) bool {
	return (f.ref == "" || ref == f.ref) &&
		(f.subject == "" || subject == f.subject) &&
		(f.operation == "" || operation == f.operation) &&
		(f.decision == "" || decision == f.decision)
}
