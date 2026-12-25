// What passes between the changes of the state machine tests, time, stops and
// faults, and the comparison with the model that follows each step.

package controller

import (
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// wait lets time pass: to the edge of something that ends, or a while.
func (r *rig) wait(t *rapid.T) {
	d := rapid.SampledFrom([]time.Duration{time.Millisecond, time.Second, 30 * time.Second, 2 * time.Minute, time.Hour, 25 * time.Hour}).Draw(t, "for")
	if edge := r.until(); !edge.IsZero() && rapid.Bool().Draw(t, "to the edge") {
		d = max(0, edge.Sub(r.now())+rapid.SampledFrom([]time.Duration{-time.Millisecond, 0, time.Millisecond}).Draw(t, "past"))
	}
	if r.fault != healthy || r.c.Current() == nil {
		// Each minute of an outage is one more attempt to recover.
		d = min(d, 2*time.Minute)
	}
	// A recovery needs every write, the receipts too.
	r.shaky = r.shaky || r.fault.stops() || r.fault != healthy && r.c.Current() == nil
	synctest.Sleep(d)
}

func (r *rig) stopped(t *rapid.T) {
	away := rapid.SampledFrom([]time.Duration{0, 0, time.Second, time.Minute, time.Hour, 25 * time.Hour}).Draw(t, "away")
	back := rapid.SampledFrom([]time.Duration{0, 0, 0, 0, store.ClockTolerance, store.ClockTolerance + time.Millisecond, time.Minute}).Draw(t, "back")
	r.restart(t, away, back)
}

func (r *rig) breaks(faults ...trouble) func(*rapid.T) {
	return func(t *rapid.T) {
		if r.fault != healthy {
			r.set(t, healthy)
			return
		}
		r.set(t, rapid.SampledFrom(faults).Draw(t, "fault"))
	}
}

// check compares the running gateway with the model.
func (r *rig) check(t *rapid.T) {
	synctest.Wait()
	r.settle()
	if now := r.now(); now.After(r.high) {
		r.high = now
	}
	g := r.c.Current()
	if g != nil && g.Lapsed(r.c.Clock()) {
		if r.wall <= 0 && !r.late {
			t.Fatalf("generation %s is published after its deadline %s", g.ID(), g.NotAfter())
		}
		// The next request after a clock step finds the generation over.
		r.c.Expired(g)
		synctest.Wait()
		g = r.c.Current()
	}
	if subject := r.differing(); subject != "" {
		t.Fatalf("the block of %s is not as answered", subject)
	}
	if g == nil {
		if !r.shaky && !r.now().Before(r.unsure) {
			t.Fatalf("no policy is served: %s", r.c.State())
		}
		return
	}
	if r.now().Before(r.trusted) {
		t.Fatal("a policy is served though the clock is behind the recorded time")
	}
	r.trusted = time.Time{} // the recorded time counts at a start only
	r.shaky = r.shaky && (r.fault != healthy || r.lossy)
	if what := r.differs(g); what != "" {
		t.Fatalf("generation %s until %s differs from the model in: %s", g.ID(), g.NotAfter(), what)
	}
	r.kept(t)
	if len(r.versions) != r.examined {
		r.examined = len(r.versions)
		r.history(t)
	}
}
