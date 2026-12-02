// Weighted sliding-window rate limiter and its counters.

package pipeline

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// counterKey identifies one quota: an operation and the trusted key it is
// counted by. It does not include the generation, so publishing a policy
// never grants a fresh quota.
type counterKey struct {
	operation string
	keyType   string
	key       string
}

// windowKey identifies one sliding-window counter within a shared quota.
type windowKey struct {
	quota  counterKey
	window int64
}

// counter is the state of one approximate sliding window: the requests
// admitted in the current bucket and in the bucket before it. Buckets are
// window milliseconds long and anchored at the Unix epoch.
type counter struct {
	window   int64
	bucket   int64
	current  int64
	previous int64
	key      windowKey
	index    int // position in the limiter's expiry queue
}

// removable is the first time at which both of the counter's buckets have
// ended, so its estimate is zero: now/window >= bucket+2.
func (c *counter) removable() int64 {
	return (c.bucket + 2) * c.window
}

// roll moves the counter to the bucket containing now. A time before the
// current bucket leaves it unchanged.
func (c *counter) roll(now int64) {
	bucket := now / c.window
	switch {
	case bucket == c.bucket+1:
		c.previous, c.current = c.current, 0
	case bucket > c.bucket+1:
		c.previous, c.current = 0, 0
	}
	if bucket > c.bucket {
		c.bucket = bucket
	}
}

// usage returns the weighted request count multiplied by the window, so the
// admission rule is exact integer arithmetic. A time before the bucket start
// weighs the previous bucket fully.
func (c *counter) usage(now int64) int64 {
	elapsed := max(now-c.bucket*c.window, 0)
	return c.current*c.window + c.previous*(c.window-elapsed)
}

// wait returns how many milliseconds after now the next request on this
// counter would be admitted under a limit of count requests per window, with
// nothing else counted meanwhile. Admission needs usage <= (count-1)*window.
// While the current bucket is within that, only the previous bucket's
// weight must fade; otherwise the current bucket must first become the
// previous one and then fade enough.
func (c *counter) wait(now, count int64) int64 {
	allowed := (count - 1) * c.window
	start := c.bucket * c.window
	if c.current*c.window <= allowed {
		if c.previous == 0 {
			return 0
		}
		offset := c.window - (allowed-c.current*c.window)/c.previous
		return max(start+offset-now, 0)
	}
	offset := c.window - allowed/c.current
	return start + c.window + offset - now
}

type rateDecision int

const (
	rateAdmitted rateDecision = iota
	rateExceeded
	rateNoCapacity
)

// ceilSeconds rounds a wait in milliseconds up to whole seconds, the unit
// of Retry-After.
func ceilSeconds(ms int64) int64 {
	const perSecond = int64(time.Second / time.Millisecond)
	return (ms + perSecond - 1) / perSecond
}

// Limiter holds the counters of every rate rule on this gateway node. One
// mutex makes each check and increment a single atomic decision.
type Limiter struct {
	mu         sync.Mutex
	counters   map[windowKey]*counter
	byQuota    map[counterKey][]*counter
	size       atomic.Int64 // len(counters), read without the lock (Size)
	expiry     expiryQueue  // the same counters, earliest removable first
	admissions int
	capacity   int
}

// NewLimiter holds at most capacity counters. Subject and public-address
// cardinality is untrusted: a full table fails closed, and expired counters
// are swept without resetting live quotas.
func NewLimiter(capacity int) *Limiter {
	return &Limiter{counters: map[windowKey]*counter{}, byQuota: map[counterKey][]*counter{}, capacity: capacity}
}

// admit applies rule at now (Unix milliseconds): with C requests admitted in
// the current bucket, P in the previous one and offset d into the current
// bucket, the request is admitted when C + P*(W-d)/W + 1 <= N, and only an
// admitted request is counted. When windows names distinct windows sharing
// key, each window has its own counter and an admitted request is counted in
// all of them in one critical section; if any counter cannot be created at
// capacity, admit answers rateNoCapacity before counting. A refusal also
// returns the whole seconds, at least one, until key would next admit a
// request (RFC 9110 section 10.2.3), read in the same critical section.
func (l *Limiter) admit(key counterKey, rule *compile.RateRule, windows []int64, now int64) (rateDecision, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()

	var single [1]int64
	if len(windows) == 0 {
		single[0] = rule.Window()
		windows = single[:]
	}

	var carried int64
	var obsolete []*counter
	for _, c := range l.byQuota[key] {
		removable := c.removable()
		c.roll(now)
		if c.removable() != removable {
			l.expiry.fix(c.index)
		}
		if !slices.Contains(windows, c.window) {
			used := (c.usage(now) + c.window - 1) / c.window
			carried = max(carried, used)
			obsolete = append(obsolete, c)
		}
	}

	own := l.counters[windowKey{quota: key, window: rule.Window()}]
	if own != nil && own.usage(now)+rule.Window() > rule.Count()*rule.Window() {
		return rateExceeded, max(ceilSeconds(own.wait(now, rule.Count())), 1)
	}

	var activeBuf [4]*counter
	targets := activeBuf[:0]
	var missing []int64
	for _, w := range windows {
		if c := l.counters[windowKey{quota: key, window: w}]; c != nil {
			targets = append(targets, c)
		} else {
			missing = append(missing, w)
		}
	}
	if len(missing) > 0 || len(obsolete) > 0 {
		if !l.ensureRoom(obsolete, len(missing), now) {
			return rateNoCapacity, 0
		}
		for _, c := range obsolete {
			if _, ok := l.counters[c.key]; ok {
				l.expiry.remove(c.index)
				l.deleteCounter(c)
			}
		}
		for _, w := range missing {
			c := l.addCounter(windowKey{quota: key, window: w}, now/w, carried)
			targets = append(targets, c)
			if w == rule.Window() {
				own = c
			}
		}
		l.size.Store(int64(len(l.counters)))
		if own != nil && own.usage(now)+rule.Window() > rule.Count()*rule.Window() {
			return rateExceeded, max(ceilSeconds(own.wait(now, rule.Count())), 1)
		}
	}

	for _, c := range targets {
		c.current++
	}
	l.admissions++
	if l.admissions%compile.SweepInterval == 0 {
		l.sweep(now, compile.SweepInterval)
	}
	return rateAdmitted, 0
}

func (l *Limiter) ensureRoom(obsolete []*counter, missing int, now int64) bool {
	live := func() int {
		n := 0
		for _, c := range obsolete {
			if _, ok := l.counters[c.key]; ok {
				n++
			}
		}
		return n
	}
	if len(l.counters)+missing-live() > l.capacity {
		l.sweep(now, compile.SweepInterval)
	}
	return len(l.counters)+missing-live() <= l.capacity
}

func (l *Limiter) addCounter(key windowKey, bucket, current int64) *counter {
	c := &counter{window: key.window, bucket: bucket, current: current, key: key}
	l.counters[key] = c
	l.byQuota[key.quota] = append(l.byQuota[key.quota], c)
	l.expiry.push(c)
	return c
}

func (l *Limiter) deleteCounter(c *counter) {
	delete(l.counters, c.key)
	list := l.byQuota[c.key.quota]
	for i, other := range list {
		if other == c {
			last := len(list) - 1
			list[i], list[last] = list[last], nil
			if last == 0 {
				delete(l.byQuota, c.key.quota)
			} else {
				l.byQuota[c.key.quota] = list[:last]
			}
			return
		}
	}
}

// sweep removes up to budget counters whose current and previous buckets have
// both ended. Their estimate is zero, so removing them never changes a
// decision. It visits only the counters it removes, so a full table of live
// counters costs no scan, and the budget keeps a burst of keys that expired
// together from stalling the one request that triggers the sweep.
func (l *Limiter) sweep(now int64, budget int) {
	for ; budget > 0 && len(l.expiry) > 0 && l.expiry[0].removable() <= now; budget-- {
		c := l.expiry.pop()
		l.deleteCounter(c)
	}
	l.size.Store(int64(len(l.counters)))
}

// Size returns the number of counters held, without taking the lock every
// request takes.
func (l *Limiter) Size() int { return int(l.size.Load()) }

// Capacity returns the most counters the limiter holds.
func (l *Limiter) Capacity() int { return l.capacity }
