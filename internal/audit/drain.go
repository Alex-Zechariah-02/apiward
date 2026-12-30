// The end of the log: one drain, started once with its bound. It closes the
// registration of producers and stops the archiver, waits for the producers and
// then the archiver while the writer goes on saving, lets the writer finish
// (closing.go) and releases the log's lock last. The drain does not end at its
// bound: a worker that can still change the files keeps their lock.

package audit

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type drain struct {
	once sync.Once
	by   time.Time
	idle <-chan struct{}
	// step is the step that runs, for a caller who does not wait for the end.
	step atomic.Pointer[string]
	// failed holds the steps the writer could not do; set before the writer ends.
	failed []Failure
	ended  chan struct{}
	err    error // the one result; set before ended closes
}

func (d *drain) enter(step string) { d.step.Store(&step) }

func (d *drain) fail(step string, err error) {
	d.failed = append(d.failed, Failure{Step: step, Err: err})
}

// Drain starts the end of the log, once, without waiting for anything. From then
// on no producer can register. A clean end needs every step done before by. The
// returned channel closes when the last producer has returned.
func (a *AuditLog) Drain(by time.Time) <-chan struct{} {
	d := &a.drain
	d.once.Do(func() {
		d.by, d.ended = by, make(chan struct{})
		d.enter(StepProducers)
		d.idle = a.producers.shut()
		a.opening.mu.Lock()
		a.opening.stopped = true
		running := a.archive // no other one can start any more
		a.opening.mu.Unlock()
		running.quit()
		go func() {
			defer close(d.ended)
			d.err = a.end(running)
		}()
	})
	return d.idle
}

// Close ends the log: every record accepted from a registered producer is
// written, then the pending loss count, and a clean end is marked with
// audit.closed. It starts the drain with AuditDrainWait, unless one runs, and
// waits for its result until ctx ends. The result is nil only when every step
// was done and proved within the bound; it never changes. When ctx ends first,
// Close returns what is outstanding then, and the drain goes on.
func (a *AuditLog) Close(ctx context.Context) error {
	a.Drain(time.Now().Add(AuditDrainWait))
	select {
	case <-a.drain.ended:
	case <-ctx.Done():
	}
	return a.Ended()
}

// Ended returns the result of a drain that has ended, and otherwise what is
// outstanding now. Call it only after Drain.
func (a *AuditLog) Ended() error {
	select {
	case <-a.drain.ended:
		return a.drain.err
	default:
		steps := []Failure{{Step: *a.drain.step.Load()}}
		if err := a.OpenErr(); err != nil {
			steps = append(steps, openFailure(err))
		}
		return a.outstanding(steps...)
	}
}

// openFailure is the step that a log not open for cause has not done.
func openFailure(cause error) Failure {
	return Failure{Step: StepOpen, Err: fmt.Errorf("%w: %w", errStartFailed, cause)}
}

// end runs the steps of the drain and returns its result.
func (a *AuditLog) end(running *archiver) error {
	d := &a.drain
	<-d.idle
	d.enter(StepArchiver)
	running.wait()
	// Every producer and the archiver have returned, so nothing sends any more.
	d.enter(StepRecords)
	close(a.opening.last)
	close(a.queue)
	<-a.done
	d.enter(StepLock)
	if err := a.release(); err != nil {
		d.fail(StepLock, err)
	}
	if err := a.OpenErr(); err != nil {
		d.failed = append(d.failed, openFailure(err))
	}
	if len(d.failed) == 0 {
		// A record refused after the writer had judged the end.
		if err := a.unsettled(); err != nil {
			d.fail(StepRecords, err)
		}
	}
	if !time.Now().Before(d.by) {
		d.fail(StepBound, errLate)
	}
	if len(d.failed) == 0 {
		return nil
	}
	return a.outstanding(d.failed...)
}

func (a *AuditLog) outstanding(steps ...Failure) *Incomplete {
	accepted, lost := a.Unconfirmed()
	_, running := a.view()
	return &Incomplete{Steps: steps, Producers: a.producers.active(), Accepted: accepted, Counted: lost + a.summary.waiting(),
		Startup: a.opening.owed.Load(), Refused: a.refused.copy(), Archiving: !running.closed()}
}

// unsettled is why the records taken so far do not allow a clean end, or nil.
func (a *AuditLog) unsettled() error {
	if len(a.refused.copy()) > 0 {
		return errRefused
	}
	if accepted, lost := a.Unconfirmed(); accepted > 0 || lost > 0 || a.summary.waiting() > 0 || a.opening.owed.Load() > 0 {
		return errUnsaved
	}
	return nil
}
