// What a stop of the log could not do or prove: the steps that failed or still
// run, and the work that is outstanding.

package audit

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

// ErrIncomplete is matched by every error of a log that did not end cleanly, or
// has not ended yet.
var ErrIncomplete = errors.New("audit log incomplete")

var (
	// errStartFailed marks the end of a log whose startup failed.
	errStartFailed = errors.New("audit log failed to start")
	// errLate refuses the closing batch, and a clean result, after the bound.
	errLate = errors.New("the stop bound had passed")
	// errUnsigned refuses the closing batch without its signed checkpoint.
	errUnsigned = errors.New("the last checkpoint could not be signed")
	// errRefused refuses the closing batch after a record that must not be lost was.
	errRefused = errors.New("records that must be kept were refused")
	// errUnsaved refuses the closing batch while accepted work is not written.
	errUnsaved = errors.New("accepted records or counts are not written")
)

// The steps of a stop, in their order, as Incomplete names them.
const (
	StepOpen      = "open the log"
	StepProducers = "wait for requests and background work"
	StepArchiver  = "wait for the archiver"
	StepRecords   = "save the accepted records"
	StepClosing   = "write the closing batch"
	StepFile      = "close the file"
	StepLock      = "release the log lock"
	StepBound     = "end within the stop bound"
)

// Failure is one step of a stop that failed, or that still runs (Err nil).
type Failure struct {
	Step string
	Err  error
}

// Incomplete says what a stop has not done, at the moment it was made. It
// matches ErrIncomplete and the errors of its steps.
type Incomplete struct {
	// Steps are the steps that failed, or the one that still runs and then an opening
	// that failed.
	Steps []Failure
	// Producers counts the requests and background tasks still at work.
	Producers uint64
	// Accepted counts the accepted records not confirmed written, and Counted
	// the refusals whose count is not.
	Accepted, Counted uint64
	// Startup counts the records of the start that are not saved.
	Startup int64
	// Refused counts, by kind, the refused records that no loss count covers.
	Refused map[string]uint64
	// Archiving is set while the archiver still works on a file.
	Archiving bool
}

func (e *Incomplete) Error() string {
	var b strings.Builder
	b.WriteString(ErrIncomplete.Error())
	b.WriteString(", did not ")
	for i, failure := range e.Steps {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(failure.Step)
		if failure.Err != nil {
			fmt.Fprintf(&b, " (%v)", failure.Err)
		}
	}
	if e.Producers > 0 {
		fmt.Fprintf(&b, "; %d requests or background tasks still at work", e.Producers)
	}
	if e.Accepted > 0 || e.Counted > 0 {
		fmt.Fprintf(&b, "; %d accepted events and the count of %d refused events not confirmed written", e.Accepted, e.Counted)
	}
	if e.Startup > 0 {
		fmt.Fprintf(&b, "; %d startup records not saved", e.Startup)
	}
	for i, kind := range slices.Sorted(maps.Keys(e.Refused)) {
		if i == 0 {
			b.WriteString("; refused although they must be kept:")
		}
		fmt.Fprintf(&b, " %s %d", kind, e.Refused[kind])
	}
	if e.Archiving {
		b.WriteString("; the archiver was still working on a file")
	}
	return b.String()
}

func (e *Incomplete) Unwrap() []error {
	errs := []error{ErrIncomplete}
	for _, failure := range e.Steps {
		if failure.Err != nil {
			errs = append(errs, failure.Err)
		}
	}
	return errs
}

// refusals holds what keeps the end from being clean: by kind, the refused records
// that no loss count covers, and the changes whose outcome is not saved.
type refusals struct {
	mu    sync.Mutex
	kinds map[string]uint64
	// outcomes holds, by the change's transition ID, the tries to save its outcome whose
	// wait ended first. The change owes one record, until one of them is saved.
	outcomes map[string][]*auditEntry
	// failures holds the unsaved records of failed attempts, each owed on its own: no
	// later attempt records them.
	failures []*auditEntry
}

// owe notes that the outcome of a change that is made already is not saved.
func (r *refusals) owe(outcome *auditEntry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.prune()
	if outcome.event.Kind == TransitionFailed {
		r.failures = append(r.failures, outcome)
		return
	}
	if r.outcomes == nil {
		r.outcomes = map[string][]*auditEntry{}
	}
	change := outcome.event.Transition
	// A try that the writer did not take is never saved any more.
	tries := slices.DeleteFunc(r.outcomes[change], func(try *auditEntry) bool { return try.state.Load() != entryTaken })
	r.outcomes[change] = append(tries, outcome)
}

// settle ends what is owed for the stored outcome of a change.
func (r *refusals) settle(transition string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.outcomes, transition)
	r.prune()
}

// prune drops what the writer has saved after all; mu is held.
func (r *refusals) prune() {
	saved := func(outcome *auditEntry) bool { return outcome.saved.Load() }
	r.failures = slices.DeleteFunc(r.failures, saved)
	maps.DeleteFunc(r.outcomes, func(_ string, tries []*auditEntry) bool { return slices.ContainsFunc(tries, saved) })
}

// none reports whether nothing is refused or owed.
func (r *refusals) none() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune()
	return len(r.kinds) == 0 && len(r.outcomes) == 0 && len(r.failures) == 0
}

func (r *refusals) add(kind string, count uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kinds == nil {
		r.kinds = map[string]uint64{}
	}
	r.kinds[kind] += count
}

func (r *refusals) copy() map[string]uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.prune()
	all := map[string]uint64{}
	maps.Copy(all, r.kinds)
	for _, tries := range r.outcomes {
		all[tries[0].event.Kind]++
	}
	for _, failure := range r.failures {
		all[failure.event.Kind]++
	}
	return all
}

// counted reports whether the loss count covers a lost record of kind: the
// answer to a request or an administrator call that nothing followed. A lost
// record of any other kind leaves a gap that a clean stop must not hide.
func counted(kind string) bool {
	switch kind {
	case RequestRejected, RequestPreflight, AdminRejected, AdminDenied, summaryKind:
		return true
	}
	return false
}
