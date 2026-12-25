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
		a := &AuditLog{queue: make(chan *auditEntry, 1), evictCh: make(chan *auditEntry, 1), done: make(chan struct{})}
		a.evictCh <- &auditEntry{}
		wait, cancel := context.WithCancel(t.Context())
		evicted := make(chan error, 1)
		go func() { evicted <- a.commitEviction(wait, Event{Kind: KindEvicted, File: "old.log"}, 0) }()
		synctest.Wait()
		free := a.mu.TryLock()
		if free {
			a.mu.Unlock()
			ctx, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			var timeout *drainTimeout
			if err := a.Close(ctx); !errors.As(err, &timeout) {
				t.Errorf("close: %v, want its bound to end it", err)
			}
		}
		cancel()
		if err := <-evicted; !errors.Is(err, context.Canceled) {
			t.Errorf("the waiting record: %v, want %v", err, context.Canceled)
		}
		if !free {
			t.Error("the waiting record holds the lock that Close needs")
		}
	})
}
