// The cause of a module's Compile failure is logged, not answered.

package compile

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// broken is an extension whose Compile fails as its member says.
type broken struct{ owner }

func (broken) Compile(_ module.Operation, raw json.RawMessage) (module.Check, error) {
	if string(raw) == "true" {
		panic("compile fell over")
	}
	return nil, errors.New("no such list")
}

func TestModuleCompileFailureIsLogged(t *testing.T) {
	// Serial: temporarily owns the process-wide default logger.
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for member, causes := range map[string][]string{
		"true":  {"compile fell over", "broken.Compile"}, // the value and the stack
		"false": {"no such list"},
	} {
		logs.Reset()
		op := policy.Operation{ID: "x", Modules: map[string]json.RawMessage{"owned": json.RawMessage(member)}}
		if got := refusal(t, compileModules(op, 3, &Rule{}, []module.Control{broken{}})); got != "MODULE_FAILED@operations[3].owned" {
			t.Errorf("%s: refused as %s, want MODULE_FAILED@operations[3].owned", member, got)
		}
		var line struct{ Module, Operation, Error string }
		if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
			t.Fatalf("%s: want one log line, got %q (%v)", member, logs.String(), err)
		}
		if line.Module != "owned" || line.Operation != "x" {
			t.Errorf("%s: log %+v", member, line)
		}
		for _, cause := range causes {
			if !strings.Contains(line.Error, cause) {
				t.Errorf("%s: the log does not hold %q: %s", member, cause, line.Error)
			}
		}
	}
}
