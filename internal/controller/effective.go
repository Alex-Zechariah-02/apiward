// Applying active overrides to a base generation.

package controller

import (
	"cmp"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// applyOverrides returns a copy of base with every override applied. Each
// override must still change what its type says against this base: an
// exception must grant a permit the base lacks or raise its rate count, a
// containment must remove a permit the base has, lower its rate count or deny
// an operation the base allows. Two overrides of one target, or one that no
// longer fits, reject the whole result. The overrides are applied in
// identifier order and govern distinct targets, so neither the order they are
// given in nor any precedence decides the outcome. base itself is not changed.
func applyOverrides(base policy.Policy, overrides []store.Override) (policy.Policy, error) {
	p := base
	p.Operations = slices.Clone(base.Operations)
	p.Permits = slices.Clone(base.Permits)

	ordered := slices.SortedFunc(slices.Values(overrides), func(a, b store.Override) int { return cmp.Compare(a.ID, b.ID) })
	targets := map[string]bool{}
	for _, o := range ordered {
		if targets[o.Target] {
			return policy.Policy{}, policy.Invalid(reasonOverrideConflict, "%s", o.Target)
		}
		targets[o.Target] = true
		if err := applyOverride(&p, o); err != nil {
			return policy.Policy{}, err
		}
	}
	return p, nil
}

// applyOverride applies one override to p, whose operation and permit slices
// belong to the caller.
func applyOverride(p *policy.Policy, o store.Override) error {
	index := slices.IndexFunc(p.Operations, func(op policy.Operation) bool { return op.ID == o.Operation })
	if index < 0 {
		return policy.Invalid(policy.CodeUnknownReference, "operation")
	}
	op := &p.Operations[index]
	exception := o.Type == store.OverrideException

	switch o.Control {
	case store.ControlPermit:
		if !slices.ContainsFunc(p.Roles, func(r policy.Role) bool { return r.ID == o.Role }) {
			return policy.Invalid(policy.CodeUnknownReference, "role")
		}
		// A public operation reads no token, so a permit on it means nothing.
		if op.Auth != policy.AuthRequired {
			return policy.Invalid(policy.CodeInvalidValue, "operation")
		}
		permit := policy.Permit{Role: o.Role, Operation: o.Operation}
		held := slices.Index(p.Permits, permit)
		switch {
		case exception && held >= 0:
			return policy.Invalid(policy.CodeInvalidValue, "role")
		case exception && op.Access != policy.AccessAllow:
			// A permit cannot open an operation the base denies.
			return policy.Invalid(policy.CodeInvalidValue, "operation")
		case exception:
			p.Permits = append(p.Permits, permit)
		case held < 0:
			return policy.Invalid(policy.CodeInvalidValue, "role")
		default:
			p.Permits = slices.Delete(p.Permits, held, held+1)
		}

	case store.ControlRate:
		if op.Rate == nil {
			return policy.Invalid(policy.CodeInvalidValue, "operation")
		}
		// Only the count changes: the algorithm, window and counting key stay
		// the base rule's, so the counters already accrued keep applying.
		raises := o.Count > op.Rate.Count
		lowers := o.Count < op.Rate.Count
		if (exception && !raises) || (!exception && !lowers) {
			return policy.Invalid(policy.CodeInvalidValue, "count")
		}
		rule := *op.Rate
		rule.Count = o.Count
		op.Rate = &rule

	case store.ControlOperation:
		if o.Type != store.OverrideContainment || op.Access != policy.AccessAllow {
			return policy.Invalid(policy.CodeInvalidValue, "operation")
		}
		op.Access = "deny"

	default:
		return policy.Invalid(policy.CodeUnsupportedControl, "control")
	}
	return nil
}

// CandidateGeneration compiles p, stored with parent revision parent, with
// overrides applied and the default module registry, as an activation would
// publish it; it publishes nothing.
func CandidateGeneration(network compile.Network, p policy.Policy, parent int64, overrides []store.Override, limits policy.Limits) (*compile.Generation, error) {
	return CandidateGenerationWith(network, p, parent, overrides, limits, nil)
}

// CandidateGenerationWith compiles p as CandidateGeneration does, with
// modules supplying the compiled-in module set. A nil modules argument
// selects the default registry.
func CandidateGenerationWith(network compile.Network, p policy.Policy, parent int64, overrides []store.Override, limits policy.Limits, modules *module.Registry) (*compile.Generation, error) {
	return effectiveGenerationWith(network, p, parent, time.Time{}, overrides, limits, modules)
}

// effectiveGeneration compiles the active base with the active overrides into
// one generation. It expires at the earliest of the provisional deadline (if
// any) and the overrides' expiry times, so a generation never serves past the
// first of them. Its identity names the base revision and every override.
// It is refused when network does not allow its upstreams or the result
// exceeds limits.
func effectiveGeneration(network compile.Network, base policy.Policy, revision int64, deadline time.Time, overrides []store.Override, limits policy.Limits) (*compile.Generation, error) {
	return effectiveGenerationWith(network, base, revision, deadline, overrides, limits, nil)
}

func effectiveGenerationWith(network compile.Network, base policy.Policy, revision int64, deadline time.Time, overrides []store.Override, limits policy.Limits, modules *module.Registry) (*compile.Generation, error) {
	if len(overrides) > store.MaxActiveOverrides {
		return nil, policy.Invalid(policy.CodeLimitExceeded, "overrides")
	}
	p, err := applyOverrides(base, overrides)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, 0, len(overrides))
	for _, o := range overrides {
		ids = append(ids, o.ID)
	}
	slices.Sort(ids)

	g, err := compile.CompileWith(p, revision, earliest(deadline, overrides), limits, modules)
	if err != nil {
		return nil, err
	}
	// An upstream the operator settings no longer allow is never served.
	if err := g.CheckNetwork(network); err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		g = g.Relabel(revision, ids)
	}
	return g, nil
}

// earliest is the first of deadline (zero: none) and the overrides' expiry
// times: the moment a generation built from them stops serving.
func earliest(deadline time.Time, overrides []store.Override) time.Time {
	notAfter := deadline
	for _, o := range overrides {
		if notAfter.IsZero() || o.ExpiresAt.Before(notAfter) {
			notAfter = o.ExpiresAt
		}
	}
	return notAfter
}
