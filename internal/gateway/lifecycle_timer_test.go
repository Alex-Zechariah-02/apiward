// A deadline that passes while the gateway is stopped.

package gateway

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// A provisional base whose deadline passes while the gateway is stopped is
// rolled back at the next start, before the gateway serves; the owner after
// that does not repeat it.
func TestRestartEndsDeadlinePassedWhileStopped(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	e.Interruptible = true
	provisional := e.Policy(e.A, true)
	deadline := time.UnixMilli(time.Now().Add(time.Hour).UnixMilli())
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{Provisional: &provisional, Deadline: deadline})
	e.Start(gatewaytest.Binaries.Plain)
	if s := e.Status(); s.Revision != 2 || s.Provisional != 2 {
		t.Fatalf("before the stop %+v, want provisional revision 2", s)
	}
	e.Shutdown()
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id = 'auto-rollback:2' AND outcome = 'committed'`); n != 0 {
		t.Fatalf("%d rollbacks before the deadline, want 0", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT coalesce(provisional, 0) FROM base`); n != 2 {
		t.Fatalf("provisional %d after the stop, want 2", n)
	}

	offset := filepath.Join(e.Dir, "wall-offset")
	if err := os.WriteFile(offset, []byte(strconv.FormatInt((2*time.Hour).Milliseconds(), 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	for restart := range 2 {
		e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+offset)
		if s := e.Status(); s.Revision != 1 || s.Provisional != 0 || s.Confirmed != 1 {
			t.Fatalf("restart %d: %+v, want confirmed revision 1", restart, s)
		}
		e.Shutdown()
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE id = 'auto-rollback:2'`); n != 1 {
		t.Fatalf("%d rollbacks, want 1", n)
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT count(*) FROM transition WHERE outcome = 'committed' AND audited_at IS NULL`); n != 0 {
		t.Fatalf("%d committed transitions are unaudited", n)
	}
}
