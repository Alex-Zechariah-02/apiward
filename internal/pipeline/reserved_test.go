// Module IDs and the members of a policy operation: no module can take one.

package pipeline

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// Every member of a policy operation is a name no module can register: a
// reserved name or a built-in control's ID, so a module's settings can never
// take over a member of the operation itself, also one added later.
func TestOperationMembersAreReserved(t *testing.T) {
	for field := range reflect.TypeFor[policy.Operation]().Fields() {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("a module could register the operation member %q", name)
				}
			}()
			module.Register(probe{module.Info{ID: name, Phase: module.Traffic, Version: "1.0.0"}})
		}()
	}
}
