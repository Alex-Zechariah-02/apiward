// Control changes between two generations.

package compile

import (
	"encoding/json"
	"log/slog"
	"sort"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// ControlChange names one control and the target it applies to. It is the
// identity by which a candidate's effect on enforcement is reported, and by
// which a temporary override will be compared with a candidate.
type ControlChange struct {
	Control string `json:"control"`
	Target  string `json:"target"`
}

// PolicyChanges lists, in a stable order, every control target whose
// definition differs between two complete policies: an upstream, API,
// operation (route, method, access, authentication, body and header rules),
// its rate rule, a role or a permit (role and operation).
func PolicyChanges(before, after policy.Policy) []ControlChange {
	// encode gives a definition a comparable form; policy types always encode.
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			panic(err)
		}
		return string(data)
	}
	// collect maps each control to its targets and their definitions, in the
	// canonical form, so an order enforcement ignores (a list inside an API,
	// a schema's members) is not a change. Canonical fails only on a schema
	// that is not JSON, which DecodePolicy never accepts; such a policy is
	// compared as written.
	collect := func(p policy.Policy) map[string]map[string]string {
		if canonical, err := policy.Canonical(p); err == nil {
			p = canonical
		} else {
			slog.Warn("canonicalizing policy for diff failed", "error", err)
		}
		d := map[string]map[string]string{policy.ControlUpstream: {}, policy.ControlAPI: {}, policy.ControlOperation: {}, policy.ControlRate: {}, policy.ControlRole: {}, policy.ControlPermit: {}}
		for _, u := range p.Upstreams {
			d[policy.ControlUpstream][u.ID] = encode(u)
		}
		for _, a := range p.APIs {
			d[policy.ControlAPI][a.ID] = encode(a)
		}
		for _, op := range p.Operations {
			if op.Rate != nil {
				d[policy.ControlRate][op.ID] = encode(op.Rate)
			}
			op.Rate = nil
			d[policy.ControlOperation][op.ID] = encode(op)
		}
		for _, r := range p.Roles {
			d[policy.ControlRole][r.ID] = ""
		}
		for _, permit := range p.Permits {
			d[policy.ControlPermit][policy.PermitKey(permit.Role, permit.Operation)] = ""
		}
		return d
	}
	old, current := collect(before), collect(after)

	changes := []ControlChange{}
	for control, targets := range current {
		for target, definition := range targets {
			if previous, found := old[control][target]; !found || previous != definition {
				changes = append(changes, ControlChange{control, target})
			}
		}
		for target := range old[control] {
			if _, found := targets[target]; !found {
				changes = append(changes, ControlChange{control, target})
			}
		}
	}
	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Control != changes[j].Control {
			return changes[i].Control < changes[j].Control
		}
		return changes[i].Target < changes[j].Target
	})
	return changes
}
