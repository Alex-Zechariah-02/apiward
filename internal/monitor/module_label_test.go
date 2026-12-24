// Module failure metric labels keep every valid module ID and collapse a
// malformed one to unknown.

package monitor

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

func TestModuleFailureLabelsValidIDs(t *testing.T) {
	for _, tc := range []struct {
		code, module string
		modules      map[string]string
	}{
		{"module 1fa: timed out", "1fa", map[string]string{"1fa": audit.StageFail}},
		{"module _x: failed", "_x", map[string]string{"_x": audit.StageFail}},
		{"module Bad: x", "unknown", map[string]string{"Bad": audit.StageFail}},
		{"timed out", "1fa", map[string]string{"1fa": audit.StageFail}},
	} {
		label, module := codeLabel(audit.Event{Error: tc.code, Modules: tc.modules})
		if label != compile.CodeUnavailable.String() || module != tc.module {
			t.Errorf("%q: label %q module %q, want %q %q", tc.code, label, module, compile.CodeUnavailable.String(), tc.module)
		}
	}
}
