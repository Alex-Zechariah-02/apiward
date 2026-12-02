// Conditioned and base operations share request history without replacing
// one another's rate window.

package pipeline

import (
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func variantRates(t *testing.T, baseWindow, variantWindow int64) (*compile.Rule, *compile.Rule) {
	t.Helper()
	rate := func(seconds int64) *policy.RateRule {
		return &policy.RateRule{Algorithm: compile.RateAlgorithm, Count: 2, WindowSeconds: seconds, Key: compile.RateKeyAddress}
	}
	p := policy.Policy{SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u"}},
		Operations: []policy.Operation{
			{ID: "base", API: "a", Method: http.MethodGet, Target: "/x", Access: "allow", Auth: "none", Rate: rate(baseWindow)},
			{ID: "variant", API: "a", Method: http.MethodGet, Target: "/x", Access: "allow", Auth: "none", Rate: rate(variantWindow),
				When: &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Version", Value: "2"}}}},
		}}
	g, err := compile.Compile(p, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	_, base := g.Match("/x", http.MethodGet, compile.Inbound{})
	_, variant := g.Match("/x", http.MethodGet, compile.Inbound{Header: http.Header{"X-Version": {"2"}}})
	if base == nil || variant == nil {
		t.Fatal("compiled operations cannot be matched")
	}
	if base.Counter() != variant.Counter() {
		t.Fatal("conditioned operation does not share the base quota")
	}
	return base, variant
}

func runRuleSteps(t *testing.T, name string, l *Limiter, key counterKey, rule *compile.Rule, steps []step) {
	t.Helper()
	for i, s := range steps {
		got, _ := l.admit(key, rule.Rate(), rule.RateWindows(), s.at)
		if (got == rateAdmitted) != s.admit {
			t.Fatalf("%s step %d at %d ms: decision %v, want admit=%v", name, i, s.at, got, s.admit)
		}
	}
}

func TestVariantWindowSurvivesBaseTraffic(t *testing.T) {
	t.Parallel()
	base, variant := variantRates(t, 1, 60)
	want := []int64{1000, 60000}
	if !slices.Equal(base.RateWindows(), want) || !slices.Equal(variant.RateWindows(), want) {
		t.Fatalf("shared windows = %v / %v, want %v", base.RateWindows(), variant.RateWindows(), want)
	}
	l := NewLimiter(2)
	key := counterKey{operation: base.Counter(), keyType: base.RateKey(), key: "192.0.2.1"}
	runRuleSteps(t, "variant", l, key, variant, repeatStep(2, 0, true))
	runRuleSteps(t, "base shares quota", l, key, base, []step{{0, false}, {1000, false}, {1500, true}})
	runRuleSteps(t, "long window stays full", l, key, variant, []step{{2999, false}})
	if got := l.Size(); got != 2 {
		t.Errorf("shared quota with two windows uses %d counter entries, want 2", got)
	}
}

func TestVariantWindowIncludesEarlierBaseTraffic(t *testing.T) {
	t.Parallel()
	base, variant := variantRates(t, 1, 60)
	l := NewLimiter(2)
	key := counterKey{operation: base.Counter(), keyType: base.RateKey(), key: "192.0.2.1"}
	runRuleSteps(t, "base", l, key, base, repeatStep(2, 0, true))
	runRuleSteps(t, "variant shares earlier history", l, key, variant, []step{{2999, false}})
}

func TestVariantSharedCounterCapacityAtomic(t *testing.T) {
	t.Parallel()
	base, variant := variantRates(t, 1, 60)
	key := counterKey{operation: base.Counter(), keyType: base.RateKey(), key: "192.0.2.1"}

	l := NewLimiter(1)
	if got, _ := l.admit(key, base.Rate(), base.RateWindows(), 0); got != rateNoCapacity {
		t.Fatalf("capacity 1 with 2 windows: %v, want no capacity", got)
	}
	if got := l.Size(); got != 0 {
		t.Fatalf("failed capacity check left %d counters, want 0", got)
	}

	// Capacity 2: variant admits 1 at t=0 (occupying 1s and 60s), then 1s expires
	// and another key takes that slot. A second variant request cannot allocate
	// the missing 1s counter and must return rateNoCapacity without incrementing 60s.
	l = NewLimiter(2)
	if got, _ := l.admit(key, variant.Rate(), variant.RateWindows(), 0); got != rateAdmitted {
		t.Fatalf("first variant request: %v", got)
	}
	other := counterKey{operation: "other", keyType: compile.RateKeyAddress, key: "192.0.2.2"}
	if got, _ := l.admit(other, quota(1, 1000), nil, 2500); got != rateAdmitted {
		t.Fatalf("other key after 1s expiry: %v", got)
	}
	if got, _ := l.admit(key, variant.Rate(), variant.RateWindows(), 2500); got != rateNoCapacity {
		t.Fatalf("missing sibling counter at capacity: %v, want no capacity", got)
	}
	// Once other expires at 5000 ms, the 60s counter must still hold 1 (not 2).
	if got, _ := l.admit(key, variant.Rate(), variant.RateWindows(), 5000); got != rateAdmitted {
		t.Fatalf("variant after freeing room: %v, want admitted", got)
	}
	if got, _ := l.admit(key, variant.Rate(), variant.RateWindows(), 5000); got != rateExceeded {
		t.Fatalf("third variant in 60s window: %v, want exceeded", got)
	}
}

func TestVariantPolicyWindowChangeCarriesUsage(t *testing.T) {
	t.Parallel()
	_, v60 := variantRates(t, 1, 60)
	_, v30 := variantRates(t, 1, 30)
	l := NewLimiter(2)
	key := counterKey{operation: v60.Counter(), keyType: v60.RateKey(), key: "192.0.2.1"}
	runRuleSteps(t, "v60 fills quota", l, key, v60, repeatStep(2, 0, true))
	runRuleSteps(t, "v30 inherits 60s usage", l, key, v30, []step{{2500, false}})
}

func TestVariantSharedCounterConcurrent(t *testing.T) {
	t.Parallel()
	base, variant := variantRates(t, 1, 60)
	l := NewLimiter(policy.DefaultRateCounters)
	key := counterKey{operation: base.Counter(), keyType: base.RateKey(), key: "192.0.2.1"}
	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := range 32 {
		rule := base
		if i%2 == 1 {
			rule = variant
		}
		wg.Go(func() {
			for range 10 {
				if got, _ := l.admit(key, rule.Rate(), rule.RateWindows(), 0); got == rateAdmitted {
					admitted.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if got := admitted.Load(); got != 2 {
		t.Fatalf("concurrent base+variant admissions at t=0: %d, want 2", got)
	}
}
