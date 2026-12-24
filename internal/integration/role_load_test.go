// Membership swaps under concurrent load: every decision matches the
// generation it was made under.

package integration

import (
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// While membership changes repeatedly under concurrent load, every decision
// matches the generation it was made under: a request reaches the upstream
// only under a generation in which the caller holds a permitted role, and a
// refusal happens only under one in which it does not.
func TestRoleSwapsUnderLoad(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Interruptible = true // the ingress summary is read after a graceful stop
	e.Start(gatewaytest.Binaries.Fault)
	bobToken := gatewaytest.Issuer.TokenFor(t, "bob")

	// Whether bob may read /a/* under each generation.
	permitted := map[string]bool{e.Status().Generation: true}

	const workers = 8
	const swaps = 100
	requests := make(chan struct{}, workers)
	completed := make(chan struct{}, workers)
	var unexpected atomic.Int64
	var wg sync.WaitGroup
	// One kept connection per worker, as in TestRepeatedSwapsUnderLoad.
	transport := &http.Transport{MaxIdleConnsPerHost: workers}
	t.Cleanup(transport.CloseIdleConnections)
	for range workers {
		wg.Go(func() {
			client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			for range requests {
				req, err := http.NewRequest(http.MethodGet, "http://"+e.DataAddr+"/a/x", nil)
				if err != nil {
					t.Errorf("building a load request: %v", err)
					completed <- struct{}{}
					continue
				}
				req.Header.Set("Authorization", "Bearer "+bobToken)
				resp, err := client.Do(req)
				if err != nil {
					e.T.Logf("role-swap request failed: %v", err)
					unexpected.Add(1)
					completed <- struct{}{}
					continue
				}
				_, readErr := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if readErr != nil || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusForbidden) {
					e.T.Logf("role-swap response: status=%d read=%v", resp.StatusCode, readErr)
					unexpected.Add(1)
				}
				completed <- struct{}{}
			}
		})
	}
	defer func() {
		close(requests)
		wg.Wait()
	}()

	for i := range swaps {
		bobRoles := []string{"READER"}
		if i%2 == 0 {
			bobRoles = nil
		}
		policy := e.ProtectedPolicy()
		if bobRoles == nil {
			policy = withoutRole(policy, "READER")
		}
		// Keep eight real requests racing every publication, with an exact
		// bound. An unbounded refusal loop exhausts Windows client ports
		// because the gateway deliberately closes refused connections.
		for range workers {
			requests <- struct{}{}
		}
		outcome, code := e.Publish(controller.Change{ID: fmt.Sprintf("swap-%d", i), Expected: int64(i + 1), Policy: gatewaytest.MustJSON(policy)})
		if code != http.StatusOK {
			t.Fatalf("swap %d: %d %+v", i, code, outcome)
		}
		permitted[outcome.Generation] = bobRoles != nil
		for range workers {
			<-completed
		}
	}
	if unexpected.Load() != 0 {
		t.Fatalf("%d requests failed or got an unexpected status", unexpected.Load())
	}

	forwarded := 0
	for _, r := range e.A.Receipts() {
		if !permitted[r.Generation] || r.Headers.Get("X-Gateway-Roles") != "READER" {
			t.Fatalf("receipt under %s with roles %q, where bob holds no permitted role", r.Generation, r.Headers.Get("X-Gateway-Roles"))
		}
		forwarded++
	}
	e.Shutdown() // refusals over the per-address budget are counted in the stop's summary
	events := e.AuditEvents()
	refused := gatewaytest.SummaryRefusals(t, events)
	for _, ev := range events {
		if ev["kind"] != audit.RequestRejected {
			continue
		}
		generation, ok := ev["generation"].(string)
		if !ok || generation == "" {
			t.Fatalf("rejection without a generation: %v", ev)
		}
		if ev["reason"] != "no_permit" || permitted[generation] {
			t.Fatalf("refusal %v under a generation in which bob is permitted", ev)
		}
		refused++
	}
	t.Logf("%d swaps: %d requests reached the upstream, %d refused, each under the right generation", swaps, forwarded, refused)
	if forwarded == 0 || refused == 0 {
		t.Fatal("the load did not exercise both outcomes")
	}
	if forwarded+refused != workers*swaps {
		t.Fatalf("%d receipts plus %d refusals, want %d decisions", forwarded, refused, workers*swaps)
	}
}
