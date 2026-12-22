// Module failure metric labels keep every valid module ID and collapse a
// malformed one to unknown.

package monitor

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

func TestModuleFailureLabelsValidIDs(t *testing.T) {
	for _, tc := range []struct{ code, module string }{
		{"module 1fa: timed out", "1fa"},
		{"module _x: failed", "_x"},
		{"module Bad: x", "unknown"},
	} {
		label, module := codeLabel(tc.code)
		if label != compile.CodeUnavailable.String() || module != tc.module {
			t.Errorf("%q: label %q module %q, want %q %q", tc.code, label, module, compile.CodeUnavailable.String(), tc.module)
		}
	}
}
