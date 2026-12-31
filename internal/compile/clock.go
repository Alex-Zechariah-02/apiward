// Trusted time and generation expiry.

package compile

import (
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
)

// Expired reports whether the generation's earliest deadline has passed at
// now, a reading of Clock.Now.
func (g *Generation) Expired(now time.Time) bool {
	return !g.notAfter.IsZero() && !now.Before(g.notAfter)
}

// Lapsed is Expired at Clock.Now, reading the clock only for a generation
// that has a deadline.
func (g *Generation) Lapsed(c *Clock) bool {
	return !g.notAfter.IsZero() && g.Expired(c.Now())
}

// Clock provides trusted time for a controller and its readers.
type Clock struct {
	// start anchors the monotonic clock to the wall clock once at startup.
	// It is never changed.
	start time.Time

	// lead is the furthest, in nanoseconds, that the wall clock has been ahead
	// of the monotonic estimate when this controller set a deadline. It only
	// grows.
	lead atomic.Int64
}

// NewClock anchors a controller's trusted clock at its creation.
func NewClock() *Clock {
	return &Clock{start: time.Now()}
}

// Now is the time against which every persisted deadline is decided
// and every controller timestamp is taken; see trusted.
func (c *Clock) Now() time.Time {
	return c.trusted(time.Now().Round(0).Add(fault.WallOffset()), time.Since(c.start))
}

// DeadlineNow is Now for setting a deadline: a provisional base's or an
// override's. keep keeps the lead the wall clock has over the monotonic
// estimate at this reading; the caller calls it once the deadline is
// committed, so a deadline set from a wall clock that is ahead is still
// reached after its own period if that clock is later set back. The cost is
// that, once the lead is kept, later timestamps stay that far ahead until a
// restart, and that restart waits for real time to pass them (the high-water
// check); the deadline's own record already carries the lead. Other readings,
// including every request and every refused change, never raise it, so a
// brief forward step with no new deadline leaves no trace. now is the same
// whether or not keep is called: it is already the later of the two clocks.
func (c *Clock) DeadlineNow() (now time.Time, keep func()) {
	wall := time.Now().Round(0).Add(fault.WallOffset())
	elapsed := time.Since(c.start)
	lead := int64(wall.Sub(c.start.Round(0).Add(elapsed)))
	keep = func() {
		for {
			seen := c.lead.Load()
			if lead <= seen || c.lead.CompareAndSwap(seen, lead) {
				return
			}
		}
	}
	return c.trusted(wall, elapsed), keep
}

// trusted returns the later of the wall clock reading wall and the wall
// time the monotonic clock implies after elapsed since start, advanced
// by the wall clock's largest lead when a deadline was set. A deadline has
// passed once either clock reaches it: a wall clock set back cannot extend it,
// and neither can a monotonic clock that stood still across a system suspend.
// A wall clock set forward ends deadlines early: safe for a permission, while a
// timed block ends with it, since its expiry is a wall time an administrator gave.
// The monotonic estimate is anchored at controller startup, not at each
// publication, so republishing after a wall clock change cannot move a
// deadline either.
func (c *Clock) trusted(wall time.Time, elapsed time.Duration) time.Time {
	estimate := c.start.Round(0).Add(elapsed + time.Duration(c.lead.Load()))
	if wall.After(estimate) {
		return wall
	}
	return estimate
}
