// Checks of compiled-in modules, compiled with each operation's rule.

package compile

import (
	"encoding/json"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

type ModuleCheck struct {
	ID    string
	Check module.Check
}

// Checks yields the module checks of the rule that run in phase, in ID
// order; none for a module not configured for the operation.
func (r *Rule) Checks(phase module.Phase) iter.Seq[ModuleCheck] {
	return slices.Values(r.checks[phase])
}

// hasChecks reports whether any module checks the rule's requests.
func (r *Rule) hasChecks() bool {
	for _, checks := range r.checks {
		if len(checks) > 0 {
			return true
		}
	}
	return false
}

// compileModules compiles for operation i the settings of extensions, the
// modules other than the built-ins. Ingress modules take no settings, so a
// member for one is unknown, as is a member no extension owns, which only a
// policy built in code can hold.
func compileModules(op policy.Operation, i int, r *Rule, extensions []module.Control) error {
	for _, id := range slices.Sorted(maps.Keys(op.Modules)) {
		owned := slices.ContainsFunc(extensions, func(c module.Control) bool { return c.Info().ID == id })
		if !owned {
			return policy.Invalid(policy.CodeUnknownField, "operations[%d].%s", i, id)
		}
	}
	for _, c := range extensions {
		info := c.Info()
		raw, present := op.Modules[info.ID]
		if info.Phase == module.Ingress {
			if present {
				return policy.Invalid(policy.CodeUnknownField, "operations[%d].%s", i, info.ID)
			}
			continue
		}
		check, err := CompileModule(c, module.Operation{ID: op.ID, API: op.API, Method: op.Method, Target: op.Target}, raw)
		if err != nil {
			slog.Error("module did not compile", "module", info.ID, "operation", op.ID, "error", err)
			return policy.Invalid("MODULE_FAILED", "operations[%d].%s", i, info.ID)
		}
		if check != nil {
			r.checks[info.Phase] = append(r.checks[info.Phase], ModuleCheck{ID: info.ID, Check: check})
		}
	}
	return nil
}

// CompileModule calls c's Compile, turning a panic into an error that holds
// its stack.
func CompileModule(c module.Control, op module.Operation, raw json.RawMessage) (check module.Check, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			check, err = nil, fmt.Errorf("module %s: compile panicked: %v\n%s", c.Info().ID, recovered, debug.Stack())
		}
	}()
	return c.Compile(op, raw)
}
