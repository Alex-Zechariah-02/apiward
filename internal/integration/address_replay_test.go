// A retried address block replays its stored answer after its relative
// expiry window has moved; a new request is still held to the window.

package integration

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestAddressBlockRetryReplaysAfterExpiryWindowMoves(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offset := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offset, 0)
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+offset)
	margin := 1500 * time.Millisecond
	expires := time.Now().Add(store.MinAddressExpiry + margin).UTC().Format(time.RFC3339Nano)
	body := `{"reason":"scan","expires_at":"` + expires + `"}`
	block := func(key string) (int, string) {
		code, data, _ := e.HarnessCall(http.MethodPut, "/admin/blocked-addresses/198.51.100.0%2F24", body, "Idempotency-Key", key)
		return code, data
	}
	code, first := block("address-replay-key-0001")
	if code != http.StatusOK {
		t.Fatalf("first block: %d %s", code, first)
	}
	setOffset(t, offset, margin+500*time.Millisecond)
	if code, again := block("address-replay-key-0001"); code != http.StatusOK || again != first {
		t.Fatalf("retry after the window moved: %d %s, want 200 %s", code, again, first)
	}
	code, fresh := block("address-replay-key-0002")
	var refusal map[string]string
	if code != http.StatusBadRequest || json.Unmarshal([]byte(fresh), &refusal) != nil || refusal["error"] != "bad_request" || refusal["field"] != "expires_at" {
		t.Fatalf("new request outside the window: %d %s", code, fresh)
	}
}
