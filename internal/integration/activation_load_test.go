// Activation with fixtures and under load.

package integration

import (
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// The lifecycle against the three fixture APIs, whose own receipts
// and state show what was executed. The candidate withdraws customers' right
// to create orders and grants staff the sales report. The test ends in the
// stable state for subsequent requests: one confirmed base, no provisional
// base, every activation resolved, fixtures back at their seeds.
func TestLifecycleWithFixtures(t *testing.T) {
	t.Parallel()
	e, fixtures := newFixtureEnv(t)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	seedHash := map[string]string{}
	for _, f := range gatewaytest.LoadCatalogue(t).Fixtures {
		seedHash[f.Service] = f.SeedSHA256
	}
	candidate := gatewaytest.FixturePolicy(fixtures)
	candidate.Permits = slices.DeleteFunc(candidate.Permits, func(p policy.Permit) bool { return p == policy.Permit{Role: "CUSTOMER", Operation: "orders.create"} })
	candidate.Permits = append(candidate.Permits, policy.Permit{Role: "STAFF", Operation: "reports.sales"})

	// probe resets the fixtures, then has a customer create an order and a
	// member of staff read the sales report, and checks each fixture's
	// receipts and state.
	probe := func(underCandidate bool) {
		t.Helper()
		for _, f := range fixtures {
			resetFixture(f)
		}
		order := `{"customer":"cust-001","item":"ITM-001","quantity":1}`
		create, _ := e.Request(http.MethodPost, "/orders", "application/json", order, gatewaytest.Bearer(t, "cust-001")...)
		sales, _ := e.Get("/reports/sales", gatewaytest.Bearer(t, "staff-01")...)
		counts := gatewaytest.ReceiptCounts(fixtures)
		ordersChanged := fixtures["orders"].State().SHA256 != seedHash["orders"]
		if underCandidate {
			if create != http.StatusForbidden || counts["orders"] != 0 || ordersChanged || sales != http.StatusOK || counts["reports"] != 1 {
				t.Fatalf("candidate policy: create %d, sales %d, receipts %v, orders changed %v", create, sales, counts, ordersChanged)
			}
		} else if create != http.StatusCreated || counts["orders"] != 1 || !ordersChanged || sales != http.StatusForbidden || counts["reports"] != 0 {
			t.Fatalf("confirmed base: create %d, sales %d, receipts %v, orders changed %v", create, sales, counts, ordersChanged)
		}
		if counts["inventory"] != 0 {
			t.Fatalf("inventory received %d requests", counts["inventory"])
		}
	}

	probe(false)
	_, first := e.ProvisionalFrom(harness, candidate, 1, 300, "fixtures-first")
	probe(true)
	if code, _, body := e.Resolve(harness, "rollback", first.Provisional, `"r1"`, "fixtures-first-rollback"); code != http.StatusOK {
		t.Fatalf("rollback: %d %s", code, body)
	}
	probe(false)
	_, second := e.ProvisionalFrom(harness, candidate, 1, 300, "fixtures-second")
	probe(true)
	if code, _, body := e.Resolve(harness, "confirm", second.Provisional, `"r1"`, "fixtures-second-confirm"); code != http.StatusOK {
		t.Fatalf("confirmation: %d %s", code, body)
	}
	probe(true)

	s := e.Status()
	if s.Confirmed != second.Provisional || s.Provisional != 0 || !s.NotAfter.IsZero() {
		t.Fatalf("stable state: %+v", s)
	}
	if code, _, _ := e.As(harness, http.MethodGet, "/admin/provisional", ""); code != http.StatusNotFound {
		t.Fatalf("provisional view in the stable state: %d", code)
	}
	code, body, _ := e.As(harness, http.MethodGet, "/admin/activations", "")
	items := fromJSON[struct {
		Items []store.ActivationRecord `json:"items"`
	}](t, body).Items
	if code != http.StatusOK || len(items) != 2 || items[0].Disposition != store.DispositionRolledBack || items[1].Disposition != store.DispositionConfirmed {
		t.Fatalf("activation history: %d %s", code, body)
	}
	for name, f := range fixtures {
		if state := resetFixture(f); state.SHA256 != seedHash[name] || len(f.Receipts()) != 0 {
			t.Fatalf("reset of %s: %s", name, state.SHA256)
		}
	}
}

// Under continuous traffic, every request is decided and forwarded
// by one generation while activations, rollbacks and a confirmation are
// published: a receiver only ever sees generations of the policy that sends
// requests to it, and every answer is one that policy gives.
func TestLifecycleUnderLoad(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	baseGenerations := map[string]bool{e.Status().Generation: true}
	candidateGenerations := map[string]bool{}

	stop := make(chan struct{})
	var unexpected sync.Map
	var forwarded, refused atomic.Int64
	var wg sync.WaitGroup
	// halt ends the clients once, also when an assertion ends the test early.
	halt := sync.OnceFunc(func() {
		close(stop)
		wg.Wait()
	})
	t.Cleanup(halt)
	bobToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "bob")
	aliceToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "alice")
	requests := []struct {
		method, path, body, token string
	}{
		{http.MethodGet, "/b/x", "", bobToken},
		{http.MethodPost, "/a/item", `{"n":1}`, bobToken},
		{http.MethodGet, "/a/x", "", aliceToken},
	}
	for i := range 6 {
		r := requests[i%len(requests)]
		wg.Go(func() {
			client := &http.Client{Timeout: 10 * time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				req, err := http.NewRequest(r.method, "http://"+e.DataAddr+r.path, strings.NewReader(r.body))
				if err != nil {
					t.Errorf("building a load request: %v", err)
					return
				}
				req.Header.Set("Authorization", r.token)
				if r.body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				resp, err := client.Do(req)
				if err != nil {
					unexpected.Store(r.method+" "+r.path+": "+err.Error(), "")
					continue
				}
				// A drained body lets the client reuse its connection.
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					t.Errorf("draining a load response: %v", err)
				}
				resp.Body.Close()
				switch resp.StatusCode {
				case http.StatusOK:
					forwarded.Add(1)
				case http.StatusForbidden:
					refused.Add(1)
				default:
					unexpected.Store(fmt.Sprintf("%s %s: %d", r.method, r.path, resp.StatusCode), resp.Header.Get("X-Request-Id"))
				}
			}
		})
	}

	confirmed := int64(1)
	served := e.Status().Generation
	load := traffic{e: e}
	for round := range 4 {
		load.await(served)
		_, activated := e.ProvisionalFrom(harness, e.CpaCandidate(), confirmed, 60, fmt.Sprintf("load-round-%02d", round))
		candidateGenerations[activated.Generation] = true
		load.await(activated.Generation)
		action := "rollback"
		if round == 3 {
			action = "confirm"
		}
		code, outcome, body := e.Resolve(harness, action, activated.Provisional, `"r1"`, fmt.Sprintf("load-round-%02d-%s", round, action))
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", action, code, body)
		}
		if action == "confirm" {
			candidateGenerations[outcome.Generation] = true
		} else {
			baseGenerations[outcome.Generation] = true
		}
		served = outcome.Generation
	}
	load.await(served)
	halt()

	// The audit records of an unexpected answer say which stage gave it.
	unexpected.Range(func(key, id any) bool {
		var records []map[string]any
		requestID, ok := id.(string)
		if !ok {
			t.Fatalf("unexpected answer request id %v is %T, want string", id, id)
		}
		if requestID != "" {
			records = e.RequestEvents(requestID, 1)
		}
		t.Errorf("unexpected answer: %v; audit: %v", key, records)
		return true
	})
	// A and B are reached only under the confirmed base, C only under the
	// candidate; anything else would be a request decided by one generation
	// and forwarded by another.
	for _, check := range []struct {
		rc      *gatewaytest.Receiver
		allowed map[string]bool
	}{{e.A, baseGenerations}, {e.B, baseGenerations}, {e.C, candidateGenerations}} {
		for _, r := range check.rc.Receipts() {
			if !check.allowed[r.Generation] {
				t.Fatalf("%s received a request of generation %s", check.rc.Name, r.Generation)
			}
		}
	}
	if e.A.Count() == 0 || e.B.Count() == 0 || e.C.Count() == 0 || refused.Load() == 0 {
		t.Fatalf("traffic did not exercise both policies: A %d B %d C %d refused %d", e.A.Count(), e.B.Count(), e.C.Count(), refused.Load())
	}
	t.Logf("forwarded %d, refused %d; receipts A %d B %d C %d", forwarded.Load(), refused.Load(), e.A.Count(), e.B.Count(), e.C.Count())
}

// traffic finds new requests under a generation: passed counts the receipts of
// A, B and C that an earlier wait has seen.
type traffic struct {
	e      *gatewaytest.Env
	passed [3]int
}

// await waits until a receiver holds a request forwarded under generation that
// arrived after the previous wait ended, so traffic has run under each
// published generation. Requests flow continuously, so 10 s only stops a test
// whose traffic has stalled.
func (tr *traffic) await(generation string) {
	tr.e.T.Helper()
	gatewaytest.WaitFor(tr.e.T, time.Now().Add(10*time.Second), "a new request under generation "+generation, func() bool {
		found, counts := false, [3]int{}
		for i, rc := range []*gatewaytest.Receiver{tr.e.A, tr.e.B, tr.e.C} {
			receipts := rc.Receipts()
			counts[i] = len(receipts)
			for _, r := range receipts[tr.passed[i]:] {
				found = found || r.Generation == generation
			}
		}
		if found {
			tr.passed = counts
		}
		return found
	})
}
