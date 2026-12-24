// The confirmation deadline's clock rule.

package compile

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A provisional generation expires at its deadline on whichever clock
// reaches it first; a confirmed generation never expires. The two clocks are
// set apart here as a wall clock step or a paused monotonic clock would.
// (The test gateway can also move its wall clock alone: see
// TestOverrideExpiryUnderClockChanges.)
func TestDeadlinePredicate(t *testing.T) {
	t.Parallel()
	clock := NewClock()
	deadline := time.UnixMilli(time.Now().Add(time.Hour).UnixMilli())
	g, err := Compile(benchPolicy(1), 2, deadline, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if !g.NotAfter().Equal(deadline) {
		t.Fatalf("NotAfter %v, want %v", g.NotAfter(), deadline)
	}
	wall := []struct {
		at      time.Time
		expired bool
	}{
		{deadline.Add(-time.Millisecond), false},
		{deadline, true},
		{deadline.Add(time.Millisecond), true},
	}
	for _, w := range wall {
		if got := g.Expired(w.at); got != w.expired {
			t.Errorf("wall clock %v: expired %v, want %v", w.at, got, w.expired)
		}
	}
	if g.Expired(clock.Now()) {
		t.Fatal("expired an hour before its deadline")
	}
	if !g.Expired(clock.Now().Add(time.Hour + time.Second)) {
		t.Fatal("not expired a second after its deadline on both clocks")
	}

	// The trusted time is the later of the wall clock and the monotonic
	// clock's estimate of it, measured from the clock's start.
	start := clock.start.Round(0)
	// The wall clock was set back an hour, but by the monotonic clock the
	// deadline has passed.
	monotonicDeadline := start.Add(2 * time.Hour)
	setBack := &Generation{notAfter: monotonicDeadline}
	lead := clock.trusted(time.Time{}, 0).Sub(start)
	if now := clock.trusted(monotonicDeadline.Add(-time.Hour), 2*time.Hour); !setBack.Expired(now) || now.Before(monotonicDeadline.Add(lead)) {
		t.Fatalf("a wall clock set back extended the deadline (trusted time %v)", now)
	}
	// The monotonic clock paused (system suspend) while the wall clock moved
	// past the deadline.
	wallDeadline := start.Add(3 * time.Hour)
	suspended := &Generation{notAfter: wallDeadline}
	if now := clock.trusted(wallDeadline.Add(time.Millisecond), time.Hour); !suspended.Expired(now) || !now.Equal(wallDeadline.Add(time.Millisecond)) {
		t.Fatalf("a paused monotonic clock extended the deadline (trusted time %v)", now)
	}
	// Neither clock has reached the deadline.
	if now := clock.trusted(wallDeadline.Add(-time.Minute), time.Hour); suspended.Expired(now) {
		t.Fatalf("expired before either clock reached the deadline (trusted time %v)", now)
	}
	confirmed, err := Compile(benchPolicy(1), 2, time.Time{}, policy.Limits{})
	if err != nil || confirmed.Expired(clock.Now().Add(1000*time.Hour)) {
		t.Fatalf("a confirmed generation expired: %v", err)
	}
}

func TestGenerationDeadlineMatchesIdentity(t *testing.T) {
	t.Parallel()
	base := time.UnixMilli(1_800_000_000_000).UTC()
	a, err := Compile(benchPolicy(1), 2, base.Add(200*time.Microsecond), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := Compile(benchPolicy(1), 2, base.Add(700*time.Microsecond), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if !a.NotAfter().Equal(b.NotAfter()) || a.ID() != b.ID() {
		t.Fatalf("one millisecond: deadlines %v and %v, IDs %q and %q, want one of each", a.NotAfter(), b.NotAfter(), a.ID(), b.ID())
	}
	next, err := Compile(benchPolicy(1), 2, base.Add(1200*time.Microsecond), policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if next.NotAfter().Equal(a.NotAfter()) || next.ID() == a.ID() {
		t.Fatalf("the next millisecond: deadlines %v and %v, IDs %q and %q, want two of each", a.NotAfter(), next.NotAfter(), a.ID(), next.ID())
	}
}
