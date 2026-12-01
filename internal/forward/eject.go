// Upstream fast-fail: an endpoint that refuses connections repeatedly is
// ejected for a while, so requests to it fail at once instead of each
// waiting for a dial to fail.

package forward

import (
	"errors"
	"sync"
	"time"
)

// errEjected refuses a request to an ejected endpoint; it was never sent.
var errEjected = errors.New("upstream ejected after repeated connection failures")

// The first ejection lasts ejectFirst; each repeated one doubles it, up to
// ejectLongest (Envoy outlier detection's base and maximum ejection times
// are 30 s and 300 s; a gateway in front of a few upstreams returns sooner).
const (
	ejectFirst   = time.Second
	ejectLongest = 30 * time.Second
)

// ejector counts consecutive connection failures per endpoint address. After
// `after` of them the endpoint is ejected: requests to it fail at once until
// the ejection time has passed; then one request probes it while the others
// still fail. A connection that succeeds resets the endpoint; a failed probe
// ejects it again for twice as long. Requests are never resent.
type ejector struct {
	after int // 0: never eject
	mu    sync.Mutex
	// nextProbe gives each active probe a distinct non-zero token.
	nextProbe uint64
	// states holds only endpoints with a failure since their last success,
	// so it is bounded by the policy's endpoints that are failing.
	states map[string]*ejection
}

// phase is where an endpoint with a failure since its last success stands:
// counting failures below the threshold; ejected, refusing until its time
// ends; or probing, with the one probe in flight. A success removes the
// endpoint; a failure while counting at the threshold, or a failed probe,
// ejects it; the first request after the ejection time starts the probe; a
// probe whose client left returns the endpoint to ejected, so the next
// request probes.
type phase int

const (
	counting phase = iota
	ejected
	probing
)

type ejection struct {
	phase    phase
	failures int
	until    time.Time     // the end of the ejection, once ejected
	wait     time.Duration // the last ejection's length
	probe    uint64        // the probe's token while probing
}

func newEjector(after int) *ejector {
	return &ejector{after: after, states: map[string]*ejection{}}
}

// admit reports whether a request may be sent to address at now, and returns a
// non-zero probe token when this request owns the single post-ejection probe.
func (e *ejector) admit(address string, now time.Time) (bool, uint64) {
	if e.after == 0 {
		return true, 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.states[address]
	if s == nil || s.phase == counting {
		return true, 0
	}
	if s.phase == probing || now.Before(s.until) {
		return false, 0
	}
	e.nextProbe++
	s.phase, s.probe = probing, e.nextProbe
	return true, s.probe
}

// result records whether a request admitted to address could connect.
func (e *ejector) result(address string, connected bool, probe uint64, now time.Time) {
	if e.after == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.states[address]
	// Only the probe's own result counts while ejected or probing.
	if probe != 0 {
		if s == nil || s.phase != probing || s.probe != probe {
			return
		}
	} else if s != nil && s.phase != counting {
		return
	}
	if connected {
		delete(e.states, address)
		return
	}
	if s == nil {
		s = &ejection{}
		e.states[address] = s
	}
	s.failures++
	if s.phase == counting && s.failures < e.after {
		return
	}
	s.wait = min(max(2*s.wait, ejectFirst), ejectLongest)
	s.phase, s.until, s.probe = ejected, now.Add(s.wait), 0
}

// settle records a request admitted to address that never connected. One
// whose client went away first says nothing about the endpoint; if it owned
// the probe, it passes the probe's turn to the next request.
func (e *ejector) settle(address string, probe uint64, clientGone bool, now time.Time) {
	if clientGone {
		if probe != 0 {
			e.release(address, probe)
		}
		return
	}
	e.result(address, false, probe, now)
}

// release passes probe's turn on address to the next request.
func (e *ejector) release(address string, probe uint64) {
	if e.after == 0 || probe == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if s := e.states[address]; s != nil && s.phase == probing && s.probe == probe {
		s.phase, s.probe = ejected, 0
	}
}
