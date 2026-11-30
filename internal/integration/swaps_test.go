// Repeated generation swaps under load, with the gateway's memory reported.

package integration

import (
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestRepeatedSwapsUnderLoad(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Fault)

	// Every generation maps /a/* to exactly one receiver.
	destination := map[string]string{e.Status().Generation: "A"}

	const workers = 16
	stop := make(chan struct{})
	var requests, failures atomic.Int64
	var wg sync.WaitGroup
	stopWorkers := sync.OnceFunc(func() {
		close(stop)
		wg.Wait()
	})
	// One kept connection per worker: the default pool keeps two, so the rest
	// would each open a connection per request and use up the client ports.
	transport := &http.Transport{MaxIdleConnsPerHost: workers}
	t.Cleanup(transport.CloseIdleConnections)
	t.Cleanup(stopWorkers)
	for range workers {
		wg.Go(func() {
			// A stuck answer fails the run after 10 s instead of hanging it.
			client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp, err := client.Get("http://" + e.DataAddr + "/a/x")
				if err != nil {
					failures.Add(1)
					continue
				}
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					failures.Add(1)
				}
				if err := resp.Body.Close(); err != nil {
					failures.Add(1)
				}
				requests.Add(1)
				if resp.StatusCode != http.StatusOK {
					failures.Add(1)
				}
			}
		})
	}

	// Swaps start only once traffic flows, so they happen under load.
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the first answers", func() bool { return requests.Load() >= workers })
	before := workingSet(t, e.Process.Process.Pid)
	revision := int64(1)
	// 200 swaps keep a few seconds of load while a leak shows in the working set.
	const swaps = 200
	for i := range swaps {
		target := e.A
		if i%2 == 0 {
			target = e.B
		}
		outcome, code := e.Publish(controller.Change{ID: fmt.Sprintf("swap-%d", i), Expected: revision, Policy: gatewaytest.MustJSON(e.Policy(target, i%3 == 0))})
		if code != http.StatusOK {
			t.Fatalf("swap %d: %d %+v", i, code, outcome)
		}
		destination[outcome.Generation] = target.Name
		revision = outcome.Revision
	}
	stopWorkers()
	after := workingSet(t, e.Process.Process.Pid)

	checked := 0
	for _, rc := range []*gatewaytest.Receiver{e.A, e.B} {
		receipts := rc.Receipts()
		// Receipts at both receivers mean traffic crossed at least one swap.
		if len(receipts) == 0 {
			t.Fatalf("no request reached %s during the swaps", rc.Name)
		}
		for _, r := range receipts {
			if destination[r.Generation] != rc.Name {
				t.Fatalf("receipt at %s under generation %s, which binds /a/* to %q", rc.Name, r.Generation, destination[r.Generation])
			}
			checked++
		}
	}
	if e.C.Count() != 0 {
		t.Fatal("decoy receiver was reached")
	}

	// Matching, binding, forwarding and the event used one generation.
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, "request.forwarded") >= checked
	})
	byRequest := map[string]map[string]any{}
	forwarded := map[string]int{}
	for _, ev := range events {
		if ev["kind"] == "request.forwarded" {
			id, ok := ev["request_id"].(string)
			if !ok || id == "" {
				t.Fatalf("request.forwarded event with no request_id: %v", ev)
			}
			forwarded[id]++
			byRequest[id] = ev
		}
	}
	for _, rc := range []*gatewaytest.Receiver{e.A, e.B} {
		for _, r := range rc.Receipts() {
			ev := byRequest[r.RequestID]
			if ev == nil || ev["generation"] != r.Generation || ev["upstream"] != rc.Name {
				t.Fatalf("receipt at %s under %s, event %v", rc.Name, r.Generation, ev)
			}
			if forwarded[r.RequestID] != 1 {
				t.Fatalf("request %s has %d request.forwarded events", r.RequestID, forwarded[r.RequestID])
			}
		}
	}
	t.Logf("%d swaps, %d requests (%d non-200 or transport errors), %d receipts checked; working set %s -> %s",
		swaps, requests.Load(), failures.Load(), checked, before, after)
	if failures.Load() != 0 {
		t.Fatalf("%d requests failed during swaps", failures.Load())
	}
	// Every answered request was forwarded, so each has a checked receipt.
	if int64(checked) != requests.Load() {
		t.Fatalf("%d receipts checked for %d answered requests", checked, requests.Load())
	}
}

// workingSet reports the process's working set as shown by tasklist.
func workingSet(t *testing.T, pid int) string {
	t.Helper()
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH").Output()
	if err != nil {
		return "unavailable"
	}
	fields := strings.Split(strings.TrimSpace(string(out)), "\",\"")
	return strings.Trim(fields[len(fields)-1], "\"")
}
