// Every recorded stage maps to one of the wire stage names, and each wire
// name is reachable.

package monitor

import (
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

func TestStagesAreTheWireStages(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, name := range audit.StageNames() {
		for _, code := range []string{"", compile.CodeBlocked.String()} {
			got := stage(name, code)
			if !slices.Contains(Stages(), got) {
				t.Fatalf("stage(%q, %q) = %q, not one of Stages()", name, code, got)
			}
			if got == stageRoute && name != audit.StageName(audit.StageRoute) {
				t.Errorf("stage(%q, %q) = %q, which only ROUTE is", name, code, got)
			}
			seen[got] = true
		}
	}
	for _, wire := range Stages() {
		if !seen[wire] {
			t.Fatalf("Stages() member %q is never returned", wire)
		}
	}
}

// A decision the views do not know is not shown as a refusal.
func TestUnlistedDecisionIsUnknown(t *testing.T) {
	t.Parallel()
	for recorded, want := range map[string]string{"postponed": Unknown, "": Unknown, "reject": Refused, "refused": Refused} {
		if got := View(audit.Event{Decision: recorded}).Decision; got != want {
			t.Errorf("recorded decision %q is shown as %q, want %q", recorded, got, want)
		}
	}
}
