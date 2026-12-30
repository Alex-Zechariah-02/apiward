// The comparison of a conditioned operation with its unconditioned sibling: a client
// chooses the condition, so nothing that a request must pass may be missing there.

package compile

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// weakened is a change that makes a conditioned operation weaker than its sibling, or
// the reason why the field cannot.
type weakened struct {
	change func(variant, base *policy.Operation)
	reason string
}

// Each field of an operation, its body rule and its rate rule is decided here. A field
// that the policy gets later is missing in the table, and the test fails until somebody
// compares it or says why it cannot weaken an operation.
func TestWeakerComparesEveryField(t *testing.T) {
	t.Parallel()
	setting := func(value string) map[string]json.RawMessage {
		return map[string]json.RawMessage{"owned": json.RawMessage(value)}
	}
	decided := map[string]weakened{
		"Operation.ID":      {reason: "a name"},
		"Operation.Method":  {reason: "siblings share it"},
		"Operation.Target":  {reason: "siblings share it"},
		"Operation.When":    {reason: "the condition itself"},
		"Operation.API":     {change: func(v, _ *policy.Operation) { v.API = "b" }},
		"Operation.Access":  {change: func(_, b *policy.Operation) { b.Access = policy.AccessDeny }},
		"Operation.Auth":    {change: func(v, _ *policy.Operation) { v.Auth, v.Rate.Key = policy.AuthNone, RateKeyAddress }},
		"Operation.Body":    {change: func(_, b *policy.Operation) { b.Body = nil }},
		"Operation.Headers": {change: func(v, _ *policy.Operation) { v.Headers = nil }},
		"Operation.Rate":    {change: func(v, _ *policy.Operation) { v.Rate = nil }},
		"Operation.Modules": {change: func(v, _ *policy.Operation) { v.Modules = nil }},

		"BodyRule.MaxBytes": {change: func(v, _ *policy.Operation) { v.Body.MaxBytes++ }},
		"BodyRule.Schema": {change: func(v, _ *policy.Operation) {
			v.Body.Schema = json.RawMessage(`{"type":"object","additionalProperties":true}`)
		}},

		"RateRule.Algorithm":     {reason: "the policy knows one"},
		"RateRule.Count":         {change: func(v, _ *policy.Operation) { v.Rate.Count++ }},
		"RateRule.WindowSeconds": {change: func(v, _ *policy.Operation) { v.Rate.WindowSeconds-- }},
		"RateRule.Key":           {change: func(v, _ *policy.Operation) { v.Rate.Key = RateKeyAddress }},
	}
	registry, err := module.NewRegistry(owner{})
	if err != nil {
		t.Fatal(err)
	}
	compile := func(change func(variant, base *policy.Operation)) error {
		operation := func(id string) policy.Operation {
			return policy.Operation{ID: id, API: "a", Method: "POST", Target: "/a", Access: policy.AccessAllow, Auth: policy.AuthRequired,
				Body:    &policy.BodyRule{MaxBytes: 1024, Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{}}`)},
				Headers: json.RawMessage(`{"type":"object","additionalProperties":true,"required":["X-Mode"],"properties":{"X-Mode":{"type":"string"}}}`),
				Rate:    &policy.RateRule{Algorithm: RateAlgorithm, Count: 5, WindowSeconds: 60, Key: RateKeySubject}, Modules: setting(`{"strict":true,"level":2}`)}
		}
		base, variant := operation("base"), operation("variant")
		variant.When = &policy.When{Headers: []policy.HeaderCondition{{Name: "X-Version", Value: "2"}}}
		change(&variant, &base)
		permits := []policy.Permit{{Role: "r", Operation: "base"}}
		if variant.Auth == policy.AuthRequired { // a public operation takes no permit
			permits = append(permits, policy.Permit{Role: "r", Operation: "variant"})
		}
		_, err := CompileWith(policy.Policy{SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
			Upstreams:  []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}},
			APIs:       []policy.API{{ID: "a", Upstream: "u"}, {ID: "b", Upstream: "u"}},
			Operations: []policy.Operation{base, variant}, Roles: []policy.Role{{ID: "r"}},
			Permits: permits}, 1, time.Time{}, policy.Limits{}, registry)
		return err
	}
	seen := 0
	for _, kind := range []reflect.Type{reflect.TypeFor[policy.Operation](), reflect.TypeFor[policy.BodyRule](), reflect.TypeFor[policy.RateRule]()} {
		for _, field := range reflect.VisibleFields(kind) {
			name := kind.Name() + "." + field.Name
			row, known := decided[name]
			if !known || (row.change == nil) == (row.reason == "") {
				t.Errorf("%s: want a change that weakens an operation, or a reason why none does", name)
				continue
			}
			seen++
			if row.change == nil {
				continue
			}
			if got := refusal(t, compile(row.change)); got != "CONDITION_WEAKER@operations[1].when" {
				t.Errorf("%s weaker than its sibling: %s, want CONDITION_WEAKER", name, got)
			}
		}
	}
	if seen != len(decided) {
		t.Errorf("%d of %d decided fields exist", seen, len(decided))
	}

	for name, tc := range map[string]struct {
		change func(variant, base *policy.Operation)
		want   string
	}{
		"equal settings":        {func(v, _ *policy.Operation) { v.Modules = setting(`{ "level": 2, "strict": true }`) }, "accepted"},
		"a changed setting":     {func(v, _ *policy.Operation) { v.Modules = setting(`{"strict":false,"level":2}`) }, "CONDITION_WEAKER@operations[1].when"},
		"a setting of its own":  {func(_, b *policy.Operation) { b.Modules = nil }, "CONDITION_WEAKER@operations[1].when"},
		"a denied variant":      {func(v, _ *policy.Operation) { v.Access, v.Modules = policy.AccessDeny, nil }, "accepted"},
		"a number written anew": {func(v, _ *policy.Operation) { v.Modules = setting(`{"strict":true,"level":2.0}`) }, "CONDITION_WEAKER@operations[1].when"},
	} {
		if got := refusal(t, compile(tc.change)); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}
