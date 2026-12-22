// The shared limits (securitylogtest) against this deployment's defaults:
// the requests in flight, the audit wait, the archive bound, the free-space
// threshold and the reserve.

package gateway

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

func TestSharedLimits(t *testing.T) {
	t.Parallel()
	shared := securitylogtest.Shared()
	if pipeline.DefaultInFlight != shared.InFlight {
		t.Errorf("pipeline.DefaultInFlight = %d, want %d", pipeline.DefaultInFlight, shared.InFlight)
	}
	if controller.DefaultAuditWait != shared.Wait {
		t.Errorf("controller.DefaultAuditWait = %s, want %s", controller.DefaultAuditWait, shared.Wait)
	}
	if defaultArchiveBytes != shared.ArchiveBytes {
		t.Errorf("defaultArchiveBytes = %d, want %d", defaultArchiveBytes, shared.ArchiveBytes)
	}
	if defaultMinFree != shared.MinFree {
		t.Errorf("defaultMinFree = %d, want %d", defaultMinFree, shared.MinFree)
	}
	if defaultReserve != shared.Reserve {
		t.Errorf("defaultReserve = %d, want %d", defaultReserve, shared.Reserve)
	}
}
