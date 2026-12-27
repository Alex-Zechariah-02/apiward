// Exclusive log ownership checks and ordered release after writer and archiver exit.

package audit

import "errors"

func (a *AuditLog) checkOwner() error {
	if a.owner == nil {
		return nil
	}
	return a.owner.Check()
}

// AfterRelease runs fn once the security log lock has been released (inline if
// already released, or after stalled workers exit). Used to close outer locks
// in reverse lock order without leaking goroutines or dropping close errors.
func (a *AuditLog) AfterRelease(fn func() error) {
	if fn == nil {
		return
	}
	a.releaseMu.Lock()
	if a.ownerFree.Load() {
		a.releaseMu.Unlock()
		a.ownerErr = errors.Join(a.ownerErr, fn())
		return
	}
	a.onRelease = append(a.onRelease, fn)
	a.releaseMu.Unlock()
}

// releaseOwner releases the log family's lock once both the writer and archiver
// have returned; calling it while either worker can still touch files is a no-op.
func (a *AuditLog) releaseOwner() error {
	a.finishRelease()
	if !a.Released() {
		return nil
	}
	return a.ownerErr
}

func (a *AuditLog) finishRelease() {
	if !a.Closed() || !a.archive.closed() {
		return
	}
	a.ownerOnce.Do(func() {
		if a.owner != nil {
			a.ownerErr = a.owner.Close()
		}
		a.releaseMu.Lock()
		callbacks := a.onRelease
		a.onRelease = nil
		a.ownerFree.Store(true)
		a.releaseMu.Unlock()
		for _, fn := range callbacks {
			a.ownerErr = errors.Join(a.ownerErr, fn())
		}
		if a.releasedCh != nil {
			close(a.releasedCh)
		}
	})
}

// scheduleRelease waits in the background for stalled workers to exit after a
// timed-out Close and then releases ownership so locks do not stay held forever.
func (a *AuditLog) scheduleRelease() {
	if a.owner == nil {
		return
	}
	a.lateOnce.Do(func() {
		go func() {
			defer close(a.lateDone)
			if a.archive != nil {
				<-a.archive.done
			}
			<-a.done
			a.finishRelease()
		}()
	})
}

// Released reports whether the log's ownership lock has been released (or was
// never acquired).
func (a *AuditLog) Released() bool {
	return a.owner == nil || a.ownerFree.Load()
}

// ReleasedDone is closed once ownership has been released after both workers exit.
func (a *AuditLog) ReleasedDone() <-chan struct{} {
	if a.releasedCh == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return a.releasedCh
}
