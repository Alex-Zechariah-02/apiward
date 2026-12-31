// Requests counted by second, for the refusal spike rule: a flood that pushes requests out
// of the window does not hide itself.

package monitor

import "time"

// loadSeconds holds the seconds that the rule compares, the current one included.
const loadSeconds = 1 << 10

type load [loadSeconds]struct {
	at             int64 // the second counted here, since the start
	total, refused uint32
}

// count adds a request made elapsed after the start.
func (l *load) count(elapsed time.Duration, refused bool) {
	second := int64(elapsed / time.Second)
	s := &l[second%loadSeconds]
	if s.at != second {
		s.at, s.total, s.refused = second, 0, 0
	}
	s.total++
	if refused {
		s.refused++
	}
}

// loadShare is the requests of a period and how many of them were refused.
type loadShare struct{ total, refused int }

func (s loadShare) share() float64 { return float64(s.refused) / float64(s.total) }

// loads returns the requests of the last recent, and those of the period before that.
func (o *Observations) loads(recent, period time.Duration) (last, before loadShare) {
	o.mu.Lock()
	defer o.mu.Unlock()
	second := int64(time.Since(o.steady) / time.Second)
	for i := range o.load {
		s := &o.load[i]
		into := &before
		switch age := time.Duration(second-s.at) * time.Second; {
		case s.total == 0 || age > recent+period:
			continue
		case age <= recent:
			into = &last
		}
		into.total += int(s.total)
		into.refused += int(s.refused)
	}
	return last, before
}
