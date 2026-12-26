// Bounded refusal on a full counter table, and the limiter against a reference.

package pipeline

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A full table of live counters refuses a new key without scanning every
// counter under the lock: a refusal costs about the same with 256 times more
// counters. Comparing two tables, rather than a fixed time, holds on a slow
// or busy machine.
func TestFullTableRefusalIsBounded(t *testing.T) {
	refusal := func(capacity int) time.Duration {
		l := NewLimiter(capacity)
		rule := quota(10, 60_000)
		now := int64(1_000_000)
		for i := range capacity {
			if decision(l, counterKey{"search", compile.RateKeyAddress, "2001:db8::" + strconv.Itoa(i)}, rule, now) != rateAdmitted {
				t.Fatalf("filling the table: counter %d refused", i)
			}
		}
		// Each round runs at least 50 ms, far above a coarse clock's tick
		// (about 1 to 16 ms on Windows), and yields the cost of one refusal.
		const batch, span = 1_000, 50 * time.Millisecond
		fastest := time.Duration(1<<63 - 1)
		for range 3 {
			start, count := time.Now(), 0
			for time.Since(start) < span {
				for i := range batch {
					if got := decision(l, counterKey{"search", compile.RateKeyAddress, "2001:db8:1::" + strconv.Itoa(i)}, rule, now); got != rateNoCapacity {
						t.Fatalf("new key with a full table: %v, want no capacity", got)
					}
				}
				count += batch
			}
			fastest = min(fastest, time.Since(start)/time.Duration(count))
		}
		return fastest
	}
	small, large := refusal(policy.DefaultRateCounters/256), refusal(policy.DefaultRateCounters)
	if large > 8*small {
		t.Fatalf("a refusal took %v with %d counters and %v with %d", large, policy.DefaultRateCounters, small, policy.DefaultRateCounters/256)
	}
}

// A sweep removes a bounded number of expired counters, so the one request
// that triggers it never pays for a whole table of keys that expired together.
func TestSweepIsBounded(t *testing.T) {
	const keys = 3 * compile.SweepInterval
	l := NewLimiter(keys)
	rule := quota(10, 1_000)
	for i := range keys {
		decision(l, counterKey{"search", compile.RateKeyAddress, strconv.Itoa(i)}, rule, 0)
	}
	later := int64(10_000) // every counter above has expired
	if got := decision(l, counterKey{"search", compile.RateKeyAddress, "new"}, rule, later); got != rateAdmitted {
		t.Fatalf("new key after expiry: %v, want admitted", got)
	}
	if got, want := len(l.counters), keys-compile.SweepInterval+1; got != want {
		t.Fatalf("a full table kept %d counters after making room, want %d", got, want)
	}
	high := quota(compile.SweepInterval+10, 1_000)
	for range compile.SweepInterval - 1 {
		if got := decision(l, counterKey{"search", compile.RateKeyAddress, "new"}, high, later); got != rateAdmitted {
			t.Fatalf("periodic sweep setup admission refused: %v", got)
		}
	}
	if got, want := len(l.counters), keys-2*compile.SweepInterval+1; got != want {
		t.Fatalf("a periodic sweep left %d counters, want %d", got, want)
	}
}

// The limiter decides exactly as the original single-map limiter with full
// sweeps, and keeps exactly the same counters, for random request sequences.
func TestLimiterMatchesReference(t *testing.T) {
	short, long := quota(3, 1_000), quota(5, 7_000)
	for seed := range uint64(40) {
		random := rand.New(rand.NewPCG(seed, 99))
		capacity := []int{4, 16, 4096}[seed%3]
		l, reference := NewLimiter(capacity), newReferenceLimiter()
		reference.capacity = capacity
		now := int64(random.IntN(5_000))
		for step := range 6_000 {
			// Occasionally steps back; limiter time is Unix milliseconds, never negative.
			now = max(now+int64(random.IntN(400))-20, 0)
			rule := short
			if random.IntN(3) == 0 {
				rule = long // the same key may change window
			}
			key := counterKey{"op", compile.RateKeySubject, strconv.Itoa(random.IntN(40))}
			got, want := decision(l, key, rule, now), reference.admit(key, rule, now)
			if got != want {
				t.Fatalf("seed %d step %d: decision %v, want %v", seed, step, got, want)
			}
			if !slices.Equal(sortedWindowKeys(l.counters), sortedKeys(reference.counters)) {
				t.Fatalf("seed %d step %d: counters differ", seed, step)
			}
		}
	}
}

func sortedWindowKeys(counters map[windowKey]*counter) []string {
	keys := make([]string, 0, len(counters))
	for key := range counters {
		keys = append(keys, key.quota.operation+"/"+key.quota.keyType+"/"+key.quota.key)
	}
	slices.Sort(keys)
	return keys
}

func sortedKeys(counters map[counterKey]*tally) []string {
	keys := make([]string, 0, len(counters))
	for key := range counters {
		keys = append(keys, key.operation+"/"+key.keyType+"/"+key.key)
	}
	slices.Sort(keys)
	return keys
}

// tally is the reference's own count of one key, apart from the limiter's
// counter: the requests admitted in each bucket, and the latest bucket.
type tally struct {
	window, latest int64
	admitted       map[int64]int64
}

func newTally(window, now int64) *tally {
	return &tally{window: window, latest: now / window, admitted: map[int64]int64{}}
}

// covered is how much a window that ends at now holds, times its length: the
// latest bucket whole, the one before it by the part that the window overlaps.
func (c *tally) covered(now int64) int64 {
	overlap := min(c.latest*c.window-(now-c.window), c.window)
	return c.admitted[c.latest]*c.window + c.admitted[c.latest-1]*overlap
}

// referenceLimiter is the original limiter: one map, swept in full.
type referenceLimiter struct {
	counters   map[counterKey]*tally
	admissions int
	capacity   int
}

func newReferenceLimiter() *referenceLimiter {
	return &referenceLimiter{counters: map[counterKey]*tally{}, capacity: policy.DefaultRateCounters}
}

func (l *referenceLimiter) admit(key counterKey, rule *compile.RateRule, now int64) rateDecision {
	c := l.counters[key]
	if c == nil {
		if len(l.counters) >= l.capacity {
			l.sweep(now)
		}
		if len(l.counters) >= l.capacity {
			return rateNoCapacity
		}
		c = newTally(rule.Window(), now)
		l.counters[key] = c
	}
	c.latest = max(c.latest, now/c.window)
	if c.window != rule.Window() {
		used := (c.covered(now) + c.window - 1) / c.window
		*c = *newTally(rule.Window(), now)
		c.admitted[c.latest] = used
	}
	if c.covered(now)+rule.Window() > rule.Count()*rule.Window() {
		return rateExceeded
	}
	c.admitted[c.latest]++
	l.admissions++
	if l.admissions%compile.SweepInterval == 0 {
		l.sweep(now)
	}
	return rateAdmitted
}

func (l *referenceLimiter) sweep(now int64) {
	for key, c := range l.counters {
		if now/c.window >= c.latest+2 {
			delete(l.counters, key)
		}
	}
}
