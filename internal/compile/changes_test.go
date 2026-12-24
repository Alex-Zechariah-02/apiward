// Control changes between two policies.

package compile

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A change to an API's own settings (here its client address allow list)
// is reported as a change of that API, not only a change of its upstream.
func TestAPISettingsChange(t *testing.T) {
	before := policy.Policy{APIs: []policy.API{{ID: "a", Upstream: "u"}}}
	after := policy.Policy{APIs: []policy.API{{ID: "a", Upstream: "u", AllowAddresses: []string{"10.0.0.0/8"}}}}
	changes, err := PolicyChanges(before, after)
	if err != nil || len(changes) != 1 || changes[0] != (ControlChange{"api", "a"}) {
		t.Fatalf("changes = %v, want [{api a}] (%v)", changes, err)
	}
	// An order enforcement ignores is no change: a list inside an API, or a
	// schema's members (which would refuse a publication under an override).
	ordered := func(ranges []string, schema string) policy.Policy {
		return policy.Policy{
			APIs:       []policy.API{{ID: "a", Upstream: "u", AllowAddresses: ranges}},
			Operations: []policy.Operation{{ID: "o", API: "a", Body: &policy.BodyRule{Schema: []byte(schema)}}},
		}
	}
	if changes, err := PolicyChanges(
		ordered([]string{"10.0.0.0/8", "192.168.0.0/16"}, `{"type":"object","maxProperties":2}`),
		ordered([]string{"192.168.0.0/16", "10.0.0.0/8"}, `{"maxProperties":2,"type":"object"}`),
	); err != nil || len(changes) != 0 {
		t.Fatalf("re-ordered lists and members reported as %v (%v)", changes, err)
	}
}

// A policy without a canonical form is refused on either side, never compared
// as written.
func TestChangesRefuseMalformedSchema(t *testing.T) {
	t.Parallel()
	with := func(schema string) policy.Policy {
		return policy.Policy{Operations: []policy.Operation{{ID: "o", Body: &policy.BodyRule{Schema: []byte(schema)}}}}
	}
	valid, malformed := with(`{"type":"object"}`), with(`{"type":"object","properties":[]}`)
	for name, pair := range map[string][2]policy.Policy{"before": {malformed, valid}, "after": {valid, malformed}} {
		if changes, err := PolicyChanges(pair[0], pair[1]); err == nil {
			t.Errorf("malformed schema %s: changes %v, want an error", name, changes)
		}
	}
}
