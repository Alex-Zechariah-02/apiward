// Temporary policy override requests, checks and conflicts.

package controller

import (
	"cmp"
	"log/slog"
	"reflect"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// OverrideRequest is an administrator's proposed override. Role and Count are
// pointers so that a member the control does not take is refused rather than
// ignored.
type OverrideRequest struct {
	Type             string  `json:"type"`
	Control          string  `json:"control"`
	Operation        string  `json:"operation"`
	Role             *string `json:"role"`
	Count            *int64  `json:"count"`
	ExpiresInSeconds int64   `json:"expires_in_seconds"`
}

// overrideTarget is the control and target an override governs, in the form
// policyChanges uses, so overrides and candidates are compared by the same
// identity. Operations and roles are named by their policy identifiers, never
// by a path, so no two spellings of one target exist.
func overrideTarget(control, operation, role string) string {
	if control == store.ControlPermit {
		return policy.Target(store.ControlPermit, policy.PermitKey(role, operation))
	}
	return policy.Target(control, operation)
}

// check validates the request on its own: a supported control and action, the
// members that control takes and no others, well-formed identifiers and a
// lifetime within bounds. Whether the override fits the current policy is
// checked by applyOverrides.
func (r OverrideRequest) check() (store.Override, error) {
	if r.Type != store.OverrideException && r.Type != store.OverrideContainment {
		return store.Override{}, policy.Invalid(policy.CodeInvalidValue, "type")
	}
	switch r.Control {
	case store.ControlPermit, store.ControlRate:
	case store.ControlOperation:
		// Allowing an operation the base denies would be a temporary bypass.
		if r.Type != store.OverrideContainment {
			return store.Override{}, policy.Invalid("UNSUPPORTED_ACTION", "type")
		}
	default:
		return store.Override{}, policy.Invalid(policy.CodeUnsupportedControl, "control")
	}
	if err := policy.CheckID(r.Operation, "operation"); err != nil {
		return store.Override{}, err
	}

	o := store.Override{Type: r.Type, Control: r.Control, Operation: r.Operation}
	if (r.Role != nil) != (r.Control == store.ControlPermit) {
		return store.Override{}, policy.Invalid(policy.CodeInvalidValue, "role")
	}
	if r.Role != nil {
		if err := policy.CheckID(*r.Role, "role"); err != nil {
			return store.Override{}, err
		}
		o.Role = *r.Role
	}
	if (r.Count != nil) != (r.Control == store.ControlRate) {
		return store.Override{}, policy.Invalid(policy.CodeInvalidValue, "count")
	}
	if r.Count != nil {
		// The same count range a policy rate rule accepts.
		if !compile.RateCountValid(*r.Count) {
			return store.Override{}, policy.Invalid(policy.CodeInvalidValue, "count")
		}
		o.Count = *r.Count
	}
	if r.ExpiresInSeconds < store.MinOverrideSeconds || r.ExpiresInSeconds > store.MaxOverrideSeconds {
		return store.Override{}, policy.Invalid("INVALID_EXPIRY", "expires_in_seconds")
	}
	o.Target = overrideTarget(o.Control, o.Operation, o.Role)
	return o, nil
}

// overrideConflict returns the active override that replacing the policy
// before with after would change or invalidate, or nil. That is the case when
// the change touches one of the override's dependencies, or when it adds,
// changes or removes another operation whose target matches or lies inside
// the override's operation's target: such an operation takes requests from
// that target, or gives them back, so the override would no longer govern
// the requests it was created for.
func overrideConflict(before, after policy.Policy, overrides []store.Override) *store.Override {
	if canonical, err := policy.Canonical(before); err == nil {
		before = canonical
	} else {
		slog.Warn("canonicalizing policy for override check failed", "error", err)
	}
	if canonical, err := policy.Canonical(after); err == nil {
		after = canonical
	} else {
		slog.Warn("canonicalizing policy for override check failed", "error", err)
	}
	changed := map[string]bool{}
	var movedTargets []string
	for _, c := range compile.PolicyChanges(before, after) {
		changed[policy.Target(c.Control, c.Target)] = true
		if c.Control != store.ControlOperation {
			continue
		}
		// An operation that keeps its method, target and condition keeps the requests it takes.
		old, existed := findOperation(before, c.Target)
		current, exists := findOperation(after, c.Target)
		if existed && exists &&
			old.Method == current.Method &&
			old.Target == current.Target &&
			reflect.DeepEqual(old.When, current.When) {
			continue
		}
		if existed {
			movedTargets = append(movedTargets, old.Target)
		}
		if exists {
			movedTargets = append(movedTargets, current.Target)
		}
	}

	ordered := slices.SortedFunc(slices.Values(overrides), func(a, b store.Override) int { return cmp.Compare(a.ID, b.ID) })
	for _, o := range ordered {
		for _, target := range o.Dependencies() {
			if changed[target] {
				return &o
			}
		}
		governed, found := findOperation(before, o.Operation)
		if !found {
			return &o
		}
		for _, target := range movedTargets {
			if narrows(governed.Target, target) {
				return &o
			}
		}
	}
	return nil
}

func findOperation(p policy.Policy, id string) (policy.Operation, bool) {
	index := slices.IndexFunc(p.Operations, func(op policy.Operation) bool { return op.ID == id })
	if index < 0 {
		return policy.Operation{}, false
	}
	return p.Operations[index], true
}

// narrows reports whether an operation at target other can take requests
// from one at target governed: either on the exact same target (such as a
// conditioned sibling) or on a more specific target beneath a prefix target.
func narrows(governed, other string) bool {
	if other == governed {
		return true
	}
	prefix, isPrefix := strings.CutSuffix(governed, "*")
	if !isPrefix {
		return false
	}
	path := strings.TrimSuffix(other, "*")
	return strings.HasPrefix(path, prefix) && len(path) > len(prefix)
}
