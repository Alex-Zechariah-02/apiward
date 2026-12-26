// How an operator command records its change in the security log: the event, a
// failure, and the outcome and receipt of a committed change.

package operator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// record durably writes an operator event. No operator change proceeds
// without its record.
func (o *operatorContext) record(e audit.Event) error {
	e.Actor = o.actor
	ctx, cancel := context.WithTimeout(context.Background(), o.config.AuditTimeout)
	defer cancel()
	if err := o.audit.Commit(ctx, e); err != nil {
		return fmt.Errorf("recording %s: %w", e.Kind, err)
	}
	return nil
}

func (o *operatorContext) recordFailed(transitionID, target string, cause error) error {
	return errors.Join(cause, o.record(audit.Event{
		Kind:       audit.TransitionFailed,
		Transition: transitionID,
		Target:     target,
		Reason:     "STORE_ERROR",
	}))
}

// markAudited saves the receipt after commit so a late cancel does not fail committed work.
func (o *operatorContext) markAudited(st *store.DB, id string, at time.Time) error {
	timeout := o.config.AuditTimeout
	if timeout <= 0 {
		timeout = audit.AuditDrainWait
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(o.ctx), timeout)
	defer cancel()
	return st.MarkAudited(ctx, id, at)
}

// settle records the committed transition id and its audit receipt. The change
// is in force already, so an error is an unrecorded with done.
func (o *operatorContext) settle(st *store.DB, id, done string) error {
	if err := o.record(audit.Event{Kind: audit.TransitionCommitted, Transition: id}); err != nil {
		return &unrecorded{done: done, err: err}
	}
	return o.confirm(st, done, id)
}

// confirm saves the audit receipts of the committed transitions ids, whose
// outcome the security log holds already.
func (o *operatorContext) confirm(st *store.DB, done string, ids ...string) error {
	at := time.Now()
	for _, id := range ids {
		if err := o.markAudited(st, id, at); err != nil {
			return &unrecorded{done: done, logged: true, err: err}
		}
	}
	return nil
}

// unrecorded is err, the failure to record a change that is in force. done says
// what holds now and what to do next, so it comes first. logged: the security
// log holds the outcome and only the database's receipt of it is missing.
type unrecorded struct {
	done   string
	logged bool
	err    error
}

// What the gateway completes at its next start.
const (
	missingRecord  = "the security log does not confirm it yet, and the gateway records it at its next start"
	missingReceipt = "the security log holds it, and the gateway saves the missing receipt at its next start"
)

func (e *unrecorded) missing() string {
	if e.logged {
		return missingReceipt
	}
	return missingRecord
}

func (e *unrecorded) Error() string {
	return fmt.Sprintf("%s; %s: %v", e.done, e.missing(), e.err)
}

func (e *unrecorded) Unwrap() error { return e.err }
