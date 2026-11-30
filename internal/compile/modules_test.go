// Module members of an operation: only the compiled-in modules own them.

package compile

import (
	"encoding/json"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A module member no compiled-in module owns, which only a policy built in
// code can hold, is refused as the document decoder refuses it, instead of
// being ignored.
func TestCompileModulesRefusesUnownedMember(t *testing.T) {
	op := policy.Operation{ID: "x", Modules: map[string]json.RawMessage{"unowned": json.RawMessage("true")}}
	if got := refusal(compileModules(op, 3, &Rule{}, nil)); got != "UNKNOWN_FIELD@operations[3].unowned" {
		t.Fatalf("an unowned module member: %s, want UNKNOWN_FIELD@operations[3].unowned", got)
	}
}
