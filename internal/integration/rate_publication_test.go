// Rate counters across concurrency, publication and restart.

package integration

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Simultaneous requests near the quota never admit more than the rule
// allows, for one subject and for many at once.
func TestConcurrentRequestsThroughGateway(t *testing.T) {
	t.Parallel()
	e, _ := newRateEnv(t, func(e *gatewaytest.Env) policy.Policy {
		p := ratePolicy(e, gatewaytest.Rate(10, 60), nil)
		return p
	}, base)

	count := func(subjects []string, perSubject int) map[string][2]int {
		var mu sync.Mutex
		results := map[string][2]int{}
		var wg sync.WaitGroup
		for _, subject := range subjects {
			token := gatewaytest.Issuer.Token(t, issuertest.Changed(issuertest.ValidClaims(subject), map[string]any{"roles": []string{"READER"}}))
			for range perSubject {
				wg.Go(func() {
					req, _ := http.NewRequest(http.MethodGet, "http://"+e.DataAddr+"/a/x", http.NoBody)
					req.Header.Set("Authorization", "Bearer "+token)
					resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
					if err != nil {
						t.Error(err)
						return
					}
					resp.Body.Close()
					mu.Lock()
					defer mu.Unlock()
					r := results[subject]
					switch resp.StatusCode {
					case http.StatusOK:
						r[0]++
					case http.StatusTooManyRequests:
						r[1]++
					default:
						t.Errorf("status %d", resp.StatusCode)
					}
					results[subject] = r
				})
			}
		}
		wg.Wait()
		return results
	}

	if got := count([]string{"alice"}, 40)["alice"]; got != [2]int{10, 30} {
		t.Fatalf("alice, 40 simultaneous requests: admitted/refused %v, want [10 30]", got)
	}
	e.AssertReceipts(10, 0, 0)

	var load []string
	for i := range 8 {
		load = append(load, fmt.Sprintf("load-%d", i))
	}
	for subject, got := range count(load, 15) {
		if got != [2]int{10, 5} {
			t.Errorf("%s: admitted/refused %v, want [10 5]", subject, got)
		}
	}
	e.AssertReceipts(10+80, 0, 0)
}

// Publication keeps counters: an equivalent republication, a count change, a
// window change, disabling and re-enabling a rule, and representative
// rollback and temporary-override publications never grant a fresh quota.
// Each request uses the rule of the generation it captured.
func TestRateCountersAcrossPublication(t *testing.T) {
	t.Parallel()
	e, clock := newRateEnv(t, func(e *gatewaytest.Env) policy.Policy { return ratePolicy(e, gatewaytest.Rate(3, 60), nil) }, base)
	revision := int64(1)
	publish := func(id string, read *policy.RateRule) {
		t.Helper()
		outcome, code := e.Publish(controller.Change{ID: id, Expected: revision, Policy: gatewaytest.MustJSON(ratePolicy(e, read, nil))})
		if code != http.StatusOK {
			t.Fatalf("publish %s: %d %+v", id, code, outcome)
		}
		revision = outcome.Revision
	}
	expect := func(step string, n int, want ...int) {
		t.Helper()
		if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", n); !statusesAre(got, want...) {
			t.Fatalf("%s: %v, want %v", step, got, want)
		}
	}

	expect("first generation", 4, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusTooManyRequests)
	publish("same-rule", gatewaytest.Rate(3, 60))
	expect("equivalent republication", 1, http.StatusTooManyRequests)
	publish("count-5", gatewaytest.Rate(5, 60))
	expect("count raised to 5", 3, http.StatusOK, http.StatusOK, http.StatusTooManyRequests)
	publish("count-2", gatewaytest.Rate(2, 60))
	expect("count lowered to 2", 1, http.StatusTooManyRequests)
	publish("window-120", gatewaytest.Rate(5, 120))
	expect("window changed, usage 5 carried", 1, http.StatusTooManyRequests)
	publish("disabled", nil)
	expect("rule removed", 2, http.StatusOK, http.StatusOK)
	publish("enabled", gatewaytest.Rate(5, 120))
	expect("rule restored, earlier usage kept", 1, http.StatusTooManyRequests)
	// Representative temporary override: raise the quota, then publish the
	// previous rule back, as an expiry or rollback would.
	publish("override", gatewaytest.Rate(7, 120))
	expect("override", 3, http.StatusOK, http.StatusOK, http.StatusTooManyRequests)
	publish("override-ended", gatewaytest.Rate(5, 120))
	expect("override ended", 1, http.StatusTooManyRequests)
	// Representative rollback to the first document.
	publish("rollback", gatewaytest.Rate(3, 60))
	expect("rolled back to the first rule", 1, http.StatusTooManyRequests)
	// Real time passing is the only thing that restores quota.
	clock.set(base + 3*60000)
	expect("two windows later", 4, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusTooManyRequests)
	e.AssertReceipts(3+2+2+2+3, 0, 0)
}

// A request paused after capture keeps the rate rule of its generation even
// when a generation with another rule is published meanwhile.
func TestInFlightRequestKeepsCapturedRateRule(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, ratePolicy(e, gatewaytest.Rate(1, 60), nil), gatewaytest.SeedOptions{})
	clock := newControlledClock(t, base)
	dir := t.TempDir()
	holdFile, release := filepath.Join(dir, "captured"), filepath.Join(dir, "release")
	e.Start(gatewaytest.Binaries.Fault, clock.env(), "GATEWAY_HOLD_PATH=/a/held", "GATEWAY_HOLD_FILE="+holdFile, "GATEWAY_HOLD_RELEASE="+release)

	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusOK) {
		t.Fatalf("first request: %v", got)
	}
	result := make(chan int, 1)
	go func() {
		code, _ := e.Request(http.MethodGet, "/a/held", "", "", gatewaytest.Bearer(t, "alice")...)
		result <- code
	}()
	waitForFile(t, holdFile)
	if outcome, code := e.Publish(controller.Change{ID: "count-10", Expected: 1, Policy: gatewaytest.MustJSON(ratePolicy(e, gatewaytest.Rate(10, 60), nil))}); code != http.StatusOK {
		t.Fatalf("publish: %d %+v", code, outcome)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := <-result; code != http.StatusTooManyRequests {
		t.Fatalf("held request under the count-1 generation: %d, want 429", code)
	}
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusOK) {
		t.Fatalf("new request under the count-10 generation: %v", got)
	}
	e.AssertReceipts(2, 0, 0)
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s never appeared", path)
}

// Counters live in the gateway process: a restart starts them empty, and no
// endpoint on either listener resets them.
func TestRateCountersAndRestart(t *testing.T) {
	t.Parallel()
	e, _ := newRateEnv(t, func(e *gatewaytest.Env) policy.Policy { return ratePolicy(e, gatewaytest.Rate(2, 60), nil) }, base)
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 3); !statusesAre(got, http.StatusOK, http.StatusOK, http.StatusTooManyRequests) {
		t.Fatalf("before reset attempts: %v", got)
	}
	for _, path := range []string{"/reset", "/rate/reset", "/counters"} {
		for _, method := range []string{http.MethodPost, http.MethodDelete} {
			if code, _ := e.AdminRaw(method, path, ""); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
				t.Errorf("controller %s %s: %d", method, path, code)
			}
			if code, _ := e.Request(method, path, "", ""); code != http.StatusNotFound {
				t.Errorf("data plane %s %s: %d", method, path, code)
			}
		}
	}
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusTooManyRequests) {
		t.Fatalf("after reset attempts: %v", got)
	}

	clock := newControlledClock(t, base)
	e.Start(gatewaytest.Binaries.Fault, clock.env())
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 3); !statusesAre(got, http.StatusOK, http.StatusOK, http.StatusTooManyRequests) {
		t.Fatalf("after restart: %v", got)
	}
	e.AssertReceipts(4, 0, 0)
}
