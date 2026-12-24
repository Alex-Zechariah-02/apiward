// A security log whose recent record is damaged gives no write rate, and the
// alerts answer counts that failure.

package admin

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestAlertsCountDamagedLog(t *testing.T) {
	t.Parallel()
	c := openSeeded(t, storetest.Options{}, func(database string) {
		line := strings.Repeat("x", 1023) + "\n"
		damaged := strings.Repeat(line, 2*monitor.RateMinBytes/len(line))
		if err := os.WriteFile(filepath.Join(filepath.Dir(database), "audit.log"), []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
	})
	if reply := listed(testServer(c).handleAlerts, "/admin/alerts"); reply.Code != http.StatusOK {
		t.Fatalf("alerts: %d %s", reply.Code, reply.Body)
	}
	if got := failures(t, c, "log"); got != "1" {
		t.Fatalf("log failures counted: %s", got)
	}
}
