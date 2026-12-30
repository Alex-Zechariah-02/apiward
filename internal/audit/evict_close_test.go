// An eviction record that waits for a held writer never holds up a close.

package audit

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestCloseKeepsItsBoundBesideAWaitingEviction(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		// No writer runs, as while one is stuck in a sync, and the only place is taken.
		a := &AuditLog{queue: make(chan *auditEntry, 1), evictCh: make(chan *auditEntry, 1), done: make(chan struct{}), opening: opening{last: make(chan struct{})}}
		a.evictCh <- &auditEntry{}
		wait, cancel := context.WithCancel(t.Context())
		evicted := make(chan error, 1)
		go func() { evicted <- a.commitEviction(wait, Event{Kind: KindEvicted, File: "old.log"}, 0) }()
		synctest.Wait()
		ctx, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		started := time.Now()
		if _, ok := errors.AsType[*Incomplete](a.Close(ctx)); !ok || time.Since(started) != time.Second {
			t.Errorf("close: incomplete %t after %s, want its bound to end it", ok, time.Since(started))
		}
		cancel()
		if err := <-evicted; !errors.Is(err, context.Canceled) {
			t.Errorf("the waiting record: %v, want %v", err, context.Canceled)
		}
		close(a.done)
	})
}
