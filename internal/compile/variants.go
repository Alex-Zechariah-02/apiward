// Conditioned variants: the import's question of whether two operations would
// collide, the shared rate windows of a target's variants, and the checks that
// one variant is never weaker than the unconditioned operation beside it.

package compile

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// WhenCollide reports whether checkVariants would refuse two operations on one
// target and method as TARGET_COLLISION: both unconditioned, or both
// conditioned with the same number of conditions that one request could
// meet. An unconditioned operation beside a conditioned one is the base of
// its variants, not a collision. Conditions the compiler would refuse count
// as colliding, so the import never accepts what compiling then refuses.
func WhenCollide(a, b *policy.When) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	x, errX := compileWhen(a, 0)
	y, errY := compileWhen(b, 0)
	if errX != nil || errY != nil {
		return true
	}
	return x.count() == y.count() && x.overlaps(y)
}

func shareWindows(base *Rule, variants []*Rule) {
	for _, keyType := range RateKeys() {
		var windows []int64
		add := func(r *Rule) {
			if r.permitted && r.rate != nil && r.rateKey == keyType && !slices.Contains(windows, r.rate.window) {
				windows = append(windows, r.rate.window)
			}
		}
		add(base)
		for _, v := range variants {
			add(v)
		}
		if len(windows) <= 1 {
			continue
		}
		slices.Sort(windows)
		if base.permitted && base.rate != nil && base.rateKey == keyType {
			base.rateWindows = windows
		}
		for _, v := range variants {
			if v.permitted && v.rate != nil && v.rateKey == keyType {
				v.rateWindows = windows
			}
		}
	}
}

// keys returns the condition's header names, and its names with their values,
// each sorted by name in one string. Names are header tokens and values
// visible ASCII, so the separators cannot occur in either.
func (c *condition) keys() (names, values string) {
	headers := slices.SortedFunc(slices.Values(c.headers), func(a, b policy.HeaderCondition) int { return strings.Compare(a.Name, b.Name) })
	var n, v strings.Builder
	for _, h := range headers {
		n.WriteString(h.Name + "\x00")
		v.WriteString(h.Name + "\x00" + h.Value + "\x01")
	}
	return n.String(), v.String()
}

// weaker reports whether a conditioned rule admits a request its
// unconditioned sibling would refuse: of another API, whose address allow
// list and settings then decide instead, allowed where the sibling is denied,
// public where it is protected, a role the sibling does not permit, a rate
// rule missing, keyed differently or looser, a body the sibling refuses or
// a different or larger one, a header schema the sibling has but it lacks, or
// other module settings: only the module knows which of two is stricter.
func weaker(v, base *Rule, op, baseOp policy.Operation) bool {
	if !v.permitted {
		return false
	}
	if v.api != base.api || !base.permitted || v.public && !base.public {
		return true
	}
	for role := range v.roles {
		if !base.roles[role] {
			return true
		}
	}
	if base.rate != nil && (v.rate == nil || v.rateKey != base.rateKey || v.rate.count > base.rate.count || v.rate.window < base.rate.window) {
		return true
	}
	if v.body != nil && (base.body == nil || v.body.maxBytes > base.body.maxBytes || !sameSchema(op.Body.Schema, baseOp.Body.Schema)) {
		return true
	}
	return base.headers != nil && !sameSchema(op.Headers, baseOp.Headers) || !maps.EqualFunc(op.Modules, baseOp.Modules, sameValue)
}

// sameSchema compares two schemas in canonical form, so an order without
// meaning is no difference; a schema without that form equals none.
func sameSchema(a, b json.RawMessage) bool {
	x, errX := policy.CanonicalSchema(a)
	y, errY := policy.CanonicalSchema(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// sameValue compares two module settings as JSON values, whatever the order of
// their members; a setting that is not JSON equals none.
func sameValue(a, b json.RawMessage) bool {
	x, errX := policy.CanonicalValue(a)
	y, errY := policy.CanonicalValue(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}
