// The registration gate: whoever registered is waited for, nobody registers after
// it closed, and both follow from one decision.

package audit

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// Producers race the end of the registration. At the moment the gate reports that
// none is left, every one that got in is out again, and nobody gets in later.
func TestGateSeesNoProducerWhenIdle(t *testing.T) {
	t.Parallel()
	for round := range 500 {
		var p producers
		var inside atomic.Int64
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 4 {
			wg.Go(func() {
				<-start
				for p.register() {
					inside.Add(1)
					runtime.Gosched()
					if !p.submit() {
						t.Error("a registered producer could not hand its record over")
					}
					p.release()
					inside.Add(-1)
					p.release()
				}
			})
		}
		close(start)
		for p.active() == 0 {
			runtime.Gosched()
		}
		<-p.shut()
		if n := inside.Load(); n != 0 {
			t.Fatalf("round %d: idle with %d producers at work", round, n)
		}
		if p.register() || p.submit() || p.active() != 0 {
			t.Fatalf("round %d: the idle gate let somebody in, or counts %d", round, p.active())
		}
		wg.Wait()
	}
}

func TestReleaseNeedsARegistration(t *testing.T) {
	t.Parallel()
	for name, shut := range map[string]bool{"open": false, "closed": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var a AuditLog
			if shut {
				a.producers.shut()
			}
			defer func() {
				if recover() == nil {
					t.Error("a release without a registration went unnoticed")
				}
			}()
			a.Release()
		})
	}
}
