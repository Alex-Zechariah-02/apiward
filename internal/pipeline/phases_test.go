// Every module phase has its own pipeline stage: the stages rise in phase
// order, and a refusing check stops the request at that stage's name.

package pipeline

import (
	"net/http"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/module"
)

func TestEachPhaseHasItsStage(t *testing.T) {
	t.Parallel()
	previous := -1
	for p := module.Ingress; p <= module.Validate; p++ {
		stage := phaseStage(p)
		if stage <= previous {
			t.Errorf("phaseStage(%s) = %d, want above %d", p, stage, previous)
		}
		previous = stage
		if p == module.Ingress {
			continue
		}
		code, forwarded, record, _ := serve(t, map[string]string{p.String() + "_a": "refuse"}, Limits{})
		if code != http.StatusForbidden || forwarded || record["stage"] != audit.StageName(stage) {
			t.Errorf("%s: answer %d, forwarded %v, record %v, want 403 at stage %s", p, code, forwarded, record, audit.StageName(stage))
		}
	}
}
