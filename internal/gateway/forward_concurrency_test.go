// Forwarding while publications move an API between upstreams.

package gateway

import (
	"context"
	"net/http"
	"sync"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Concurrent allowed and denied requests while publications move API a
// between A and B: every admitted request reaches the upstream of the
// generation it captured, its outcome event names that generation, and no
// denied request reaches any upstream.
func TestNativeForwardingUnderConcurrency(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	toA, toB := e.Policy(e.A, false), e.Policy(e.B, false)
	c, _ := serveNative(e, toA, forwardTimeouts)
	const allowed, rounds, denied = 8, 25, 4
	const total = 1 + allowed*rounds
	client := workerClient(t, allowed+denied)
	receiverOf := map[string]string{c.Current().ID(): "A"}
	var mu sync.Mutex

	// Admitted under the starting generation: a guaranteed receipt at A
	// before the API moves.
	if code, _, err := fetch(client, e.DataAddr, "/a/x"); err != nil || code != http.StatusOK {
		t.Fatalf("first request: %d %v", code, err)
	}

	// published gates each allowed client's last request until the move to B
	// has committed; probed holds the move back to A until those ran.
	published, probed := make(chan struct{}), make(chan struct{})
	var publisher, clients sync.WaitGroup
	publisher.Go(func() {
		outcome, status := c.Publish(context.Background(), "test", controller.Change{ID: "concurrent-0", Expected: 1, Policy: gatewaytest.MustJSON(toB)})
		close(published)
		if status != http.StatusOK {
			t.Errorf("publication: %d %+v", status, outcome)
			return
		}
		mu.Lock()
		receiverOf[outcome.Generation] = "B"
		mu.Unlock()
		<-probed
		outcome, status = c.Publish(context.Background(), "test", controller.Change{ID: "concurrent-1", Expected: outcome.Revision, Policy: gatewaytest.MustJSON(toA)})
		if status != http.StatusOK {
			t.Errorf("publication back: %d %+v", status, outcome)
			return
		}
		mu.Lock()
		receiverOf[outcome.Generation] = "A"
		mu.Unlock()
	})
	for range allowed {
		clients.Go(func() {
			for i := range rounds {
				if i == rounds-1 {
					<-published
				}
				if code, body, err := fetch(client, e.DataAddr, "/a/x"); err != nil || code != http.StatusOK || (body != "A ok" && body != "B ok") {
					t.Errorf("allowed request: %d %q %v", code, body, err)
				}
			}
		})
	}
	for range denied {
		clients.Go(func() {
			for range 10 {
				if code, _, err := fetch(client, e.DataAddr, "/d"); err != nil || code != http.StatusForbidden {
					t.Errorf("denied request: %d %v", code, err)
				}
			}
		})
	}
	clients.Wait()
	close(probed)
	publisher.Wait()

	receipts := map[string][]gatewaytest.Receipt{"A": e.A.Receipts(), "B": e.B.Receipts()}
	if got := len(receipts["A"]) + len(receipts["B"]); got != total || e.C.Count() != 0 {
		t.Fatalf("receipts A=%d B=%d C=%d, want %d in all at A and B", len(receipts["A"]), len(receipts["B"]), e.C.Count(), total)
	}
	outcomes := map[string]string{}
	for _, ev := range e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, "request.forwarded") == total }) {
		id, idOK := ev["request_id"].(string)
		if gen, genOK := ev["generation"].(string); ev["kind"] == "request.forwarded" && idOK && genOK {
			outcomes[id] = gen
		}
	}
	for name, got := range receipts {
		for _, r := range got {
			if receiverOf[r.Generation] != name || outcomes[r.RequestID] != r.Generation || r.Path != "/a/x" {
				t.Fatalf("%s received a request under %s (whose upstream is %q), outcome under %s", name, r.Generation, receiverOf[r.Generation], outcomes[r.RequestID])
			}
		}
	}
	if len(receiverOf) < 2 {
		t.Fatalf("%d generation under load, want more than one", len(receiverOf))
	}
	if len(receipts["A"]) == 0 || len(receipts["B"]) == 0 {
		t.Fatalf("receipts A=%d B=%d, want at least one request at each upstream", len(receipts["A"]), len(receipts["B"]))
	}
}
