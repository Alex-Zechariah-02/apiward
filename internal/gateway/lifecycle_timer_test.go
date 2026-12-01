// Controller stop against the deadline timer.

package gateway

import (
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Stop racing the deadline timer leaves the rollback either complete,
// published and audited, or not started; never half done. The next owner
// always ends with the rollback applied exactly once.
func TestStopRacesDeadline(t *testing.T) {
	t.Parallel()
	outcomes := map[string]int{}
	lead := 400 * time.Millisecond
	for round := range 10 {
		e := gatewaytest.NewEnv(t)
		provisional := e.Policy(e.A, true)
		deadline := time.UnixMilli(time.Now().Add(lead).UnixMilli())
		gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{Provisional: &provisional, Deadline: deadline})
		c, _ := own(e, controllerConfig(e))
		// An owner that started too late for the earliest stop leaves only
		// one outcome reachable; later rounds give it a longer lead.
		if time.Until(deadline) < 150*time.Millisecond {
			lead = min(2*lead, 5*time.Second)
		}

		// Stop lands from 100 ms before to 80 ms after the timer: a wider
		// window than the scheduling delay of a loaded parallel test run, so
		// both outcomes occur.
		time.Sleep(time.Until(deadline.Add(time.Duration(round-5) * 20 * time.Millisecond)))
		var wg sync.WaitGroup
		errs := make([]error, 3)
		for i := range errs {
			wg.Go(func() { errs[i] = c.Stop() })
		}
		wg.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("round %d: Stop: %v", round, err)
			}
		}

		rolledBack := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id = 'auto-rollback:2' AND outcome = 'committed'`)
		base := gatewaytest.QueryInt(t, e.Database, `SELECT coalesce(provisional, 0) FROM base`)
		unaudited := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE outcome = 'committed' AND audited_at IS NULL`)
		switch {
		case rolledBack == 1 && base == 0 && unaudited == 0:
			outcomes["rolled back before the stop"]++
		case rolledBack == 0 && base == 2 && unaudited == 0:
			outcomes["stopped before the rollback"]++
		default:
			t.Fatalf("round %d: rollback %d, provisional %d, unaudited %d", round, rolledBack, base, unaudited)
		}

		// The next owner starts after the deadline, so its recovery ends the
		// provisional base however the stop raced.
		time.Sleep(time.Until(deadline.Add(time.Millisecond)))
		again, _ := own(e, controllerConfig(e))
		if g := again.Current(); g == nil || g.Revision() != 1 {
			t.Fatalf("round %d: after restart %+v", round, g)
		}
		if err := again.Stop(); err != nil {
			t.Fatal(err)
		}
		if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id = 'auto-rollback:2'`); n != 1 {
			t.Fatalf("round %d: %d rollbacks", round, n)
		}
	}
	t.Logf("outcomes: %v", outcomes)
	for _, outcome := range []string{"rolled back before the stop", "stopped before the rollback"} {
		if outcomes[outcome] == 0 {
			t.Errorf("outcome %q never occurred: %v", outcome, outcomes)
		}
	}
}
