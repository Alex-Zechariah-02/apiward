// Catalogue scenarios through the gateway.

package integration

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Every catalogue operation runs
// through the real gateway and proxy on the intended fixture, with the
// expected business outcome and state change.
func TestCatalogueThroughGateway(t *testing.T) {
	t.Parallel()
	e, fixtures := newFixtureEnv(t)
	c := gatewaytest.LoadCatalogue(t)

	for _, name := range []string{"orders", "inventory", "reports"} {
		if fixtures[name] == nil {
			t.Fatalf("fixture %s missing", name)
		}
	}

	instances := map[string]bool{}
	for _, f := range fixtures {
		instances[f.State().Instance] = true
	}
	if len(instances) != 3 {
		t.Fatalf("fixture instances %v, want three distinct processes", instances)
	}

	gatewaytest.RunScenarios(t, e, fixtures, c)
	e.AssertReceipts(0, 0, 0)
}
