// Control changes between two generations.

package compile

import (
	"encoding/json"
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
// its rate rule, a role or a permit (role and operation). It fails when
// either policy holds a schema that has no canonical form.
func PolicyChanges(before, after policy.Policy) ([]ControlChange, error) {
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
	// a schema's members) is not a change.
	collect := func(p policy.Policy) (map[string]map[string]string, error) {
		p, err := policy.Canonical(p)
		if err != nil {
			return nil, err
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
		return d, nil
	}
	old, err := collect(before)
	if err != nil {
		return nil, err
	}
	current, err := collect(after)
	if err != nil {
		return nil, err
	}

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
	return changes, nil
}
