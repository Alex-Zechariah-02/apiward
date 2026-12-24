// Condition checks: the first refusal does not depend on map order.

package compile

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// With collisions on two targets, every compilation refuses the same one
// first: map order must not choose which refusal the operator sees.
func TestFirstCollisionIsStable(t *testing.T) {
	t.Parallel()
	v2 := &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Version", Value: "2"}}}
	p := policy.Policy{SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u"}}}
	for _, target := range []string{"/x", "/y"} {
		for _, id := range []string{"", ".v2", ".v2b"} {
			op := policy.Operation{ID: "a" + target[1:] + id, API: "a", Method: "GET", Target: target, Access: "allow", Auth: "required"}
			if id != "" {
				op.When = v2
			}
			p.Operations = append(p.Operations, op)
		}
	}
	_, first := Compile(p, 1, time.Time{}, policy.Limits{})
	if first == nil {
		t.Fatal("two collisions compiled")
	}
	for range 50 {
		if _, err := Compile(p, 1, time.Time{}, policy.Limits{}); err == nil || err.Error() != first.Error() {
			t.Fatalf("refusal %v, earlier %v", err, first)
		}
	}
}

// Shared rate windows are collected only across permitted rules that share one
// counter and rate key and have more than one distinct window.
func TestWhenSharedWindows(t *testing.T) {
	t.Parallel()
	rate := func(sec int64, key string) *policy.RateRule {
		return &policy.RateRule{Algorithm: RateAlgorithm, Count: 2, WindowSeconds: sec, Key: key}
	}
	hdr := func(val string) *policy.When {
		return &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Version", Value: val}}}
	}
	p := policy.Policy{
		SchemaVersion: policy.SchemaVersion,
		Profile:       policy.ProfileCore,
		Upstreams:     []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}},
		APIs:          []policy.API{{ID: "a", Upstream: "u"}},
		Operations: []policy.Operation{
			// Distinct windows: base 1s, v2 60s, denied v3 120s (ignored).
			{ID: "diff-base", API: "a", Method: http.MethodGet, Target: "/diff", Access: "allow", Auth: "none", Rate: rate(1, RateKeyAddress)},
			{ID: "diff-v2", API: "a", Method: http.MethodGet, Target: "/diff", Access: "allow", Auth: "none", Rate: rate(60, RateKeyAddress), When: hdr("2")},
			{ID: "diff-deny", API: "a", Method: http.MethodGet, Target: "/diff", Access: "deny", Auth: "none", Rate: rate(120, RateKeyAddress), When: hdr("3")},
			// Same window: no extra window list needed.
			{ID: "same-base", API: "a", Method: http.MethodGet, Target: "/same", Access: "allow", Auth: "none", Rate: rate(60, RateKeyAddress)},
			{ID: "same-v2", API: "a", Method: http.MethodGet, Target: "/same", Access: "allow", Auth: "none", Rate: rate(60, RateKeyAddress), When: hdr("2")},
			// No unconditioned sibling: standalone counter, nil windows.
			{ID: "solo-v2", API: "a", Method: http.MethodGet, Target: "/solo", Access: "allow", Auth: "none", Rate: rate(60, RateKeyAddress), When: hdr("2")},
			// Unrated base with two variants using different rate keys: independent windows.
			{ID: "split-base", API: "a", Method: http.MethodGet, Target: "/split", Access: "allow", Auth: "required"},
			{ID: "split-sub", API: "a", Method: http.MethodGet, Target: "/split", Access: "allow", Auth: "required", Rate: rate(10, RateKeySubject), When: hdr("sub")},
			{ID: "split-addr", API: "a", Method: http.MethodGet, Target: "/split", Access: "allow", Auth: "required", Rate: rate(60, RateKeyAddress), When: hdr("addr")},
		},
	}
	g, err := Compile(p, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	rule := func(path, ver string) *Rule {
		in := Inbound{}
		if ver != "" {
			in.Header = http.Header{"X-Version": {ver}}
		}
		_, r := g.Match(path, http.MethodGet, in)
		if r == nil {
			t.Fatalf("missing rule %s v=%q", path, ver)
		}
		return r
	}
	want := []int64{1000, 60000}
	if got := rule("/diff", "").RateWindows(); !slices.Equal(got, want) {
		t.Fatalf("diff-base windows = %v, want %v", got, want)
	}
	if got := rule("/diff", "2").RateWindows(); !slices.Equal(got, want) {
		t.Fatalf("diff-v2 windows = %v, want %v", got, want)
	}
	// A caller that changes its answer changes no rule of the shared counter.
	rule("/diff", "").RateWindows()[0] = 1
	for _, version := range []string{"", "2"} {
		if got := rule("/diff", version).RateWindows(); !slices.Equal(got, want) {
			t.Fatalf("version %q windows after a caller's change = %v, want %v", version, got, want)
		}
	}
	if got := rule("/diff", "3").RateWindows(); got != nil {
		t.Fatalf("denied variant windows = %v, want nil", got)
	}
	if got := rule("/same", "").RateWindows(); got != nil {
		t.Fatalf("same-base windows = %v, want nil", got)
	}
	if got := rule("/same", "2").RateWindows(); got != nil {
		t.Fatalf("same-v2 windows = %v, want nil", got)
	}
	if got := rule("/solo", "2").RateWindows(); got != nil {
		t.Fatalf("solo-v2 windows = %v, want nil", got)
	}
	if got := rule("/split", "sub").RateWindows(); got != nil {
		t.Fatalf("split-sub windows = %v, want nil", got)
	}
	if got := rule("/split", "addr").RateWindows(); got != nil {
		t.Fatalf("split-addr windows = %v, want nil", got)
	}
}
