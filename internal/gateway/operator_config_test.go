// The operator commands get the gateway's outcome window, so a command run
// after an unclean stop records the outcomes it left unknown.

package gateway

import (
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
)

func TestOperatorConfigCarriesOutcomeWindow(t *testing.T) {
	t.Parallel()
	cfg := nativeConfig{controller: controller.Config{AuditOutcomeWindow: 7 * time.Second}}
	if got := operatorConfig(cfg).AuditOutcomeWindow; got != 7*time.Second {
		t.Fatalf("operator outcome window %v, want 7s", got)
	}
}
