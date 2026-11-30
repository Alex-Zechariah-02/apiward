// Module members of an operation: only the compiled-in modules own them.

package compile

import (
	"encoding/json"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// owner is an extension that owns the member "owned" and checks nothing.
type owner struct{}

func (owner) Info() module.Info                                               { return module.Info{ID: "owned", Phase: module.Traffic} }
func (owner) Compile(module.Operation, json.RawMessage) (module.Check, error) { return nil, nil }

// A module member no compiled-in module owns, which only a policy built in
// code can hold, is refused as the document decoder refuses it, instead of
// being ignored.
func TestCompileModulesRefusesUnownedMember(t *testing.T) {
	op := policy.Operation{ID: "x", Modules: map[string]json.RawMessage{"unowned": json.RawMessage("true")}}
	if got := refusal(t, compileModules(op, 3, &Rule{}, nil)); got != "UNKNOWN_FIELD@operations[3].unowned" {
		t.Fatalf("an unowned module member: %s, want UNKNOWN_FIELD@operations[3].unowned", got)
	}
	op.Modules = map[string]json.RawMessage{"owned": json.RawMessage("true")}
	if err := compileModules(op, 3, &Rule{}, []module.Control{owner{}}); err != nil {
		t.Fatalf("a member its module owns: %v", err)
	}
}
