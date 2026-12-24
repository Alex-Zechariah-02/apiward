// Overrides with concurrent activation and rate rules.

package integration

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// An activation and an override creation sent at the same moment are
// decided in one order: if the activation is first, the creation is refused
// as provisional; if the creation is first, the conflicting candidate is
// refused. Confirmation, rollback and an override's expiry racing at a
// provisional deadline give each its single final disposition.
func TestConcurrentOverridesAndActivation(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offset := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offset, 0)
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+offset)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	concurrently := func(calls ...func()) {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for _, call := range calls {
			wg.Go(func() {
				<-start
				call()
			})
		}
		close(start)
		wg.Wait()
	}

	orders := map[string]int{}
	for round := range 8 {
		_, staged, _ := e.Stage(harness, e.CpaCandidate(), `"r1"`, fmt.Sprintf("race-stage-%02d-xxxx", round))
		var activation, creation controller.Outcome
		var activationCode, creationCode int
		concurrently(
			func() {
				activationCode, activation, _ = e.Activate(harness, staged.Candidate, 60, `"r1"`, fmt.Sprintf("race-activate-%02d-xx", round))
			},
			func() {
				creationCode, creation, _ = e.CreateOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 600), `"r1"`, fmt.Sprintf("race-create-%02d-xxxx", round))
			},
		)
		switch {
		case activationCode == http.StatusOK && creationCode == http.StatusConflict && creation.Reason == "PROVISIONAL_ACTIVE":
			orders["activation first"]++
			if code, _, body := e.Resolve(harness, "rollback", activation.Provisional, `"r1"`, fmt.Sprintf("race-rollback-%02d-x", round)); code != http.StatusOK {
				t.Fatalf("rollback: %d %s", code, body)
			}
		case creationCode == http.StatusCreated && activationCode == http.StatusConflict && activation.Reason == "OVERRIDE_CONFLICT":
			orders["creation first"]++
			if code, _, body := revokeOverride(e, harness, creation.Override, fmt.Sprintf("race-revoke-%02d-xxx", round)); code != http.StatusOK {
				t.Fatalf("revocation: %d %s", code, body)
			}
		default:
			t.Fatalf("round %d: activation %d %+v, creation %d %+v", round, activationCode, activation, creationCode, creation)
		}
		if s := e.Status(); s.Provisional != 0 || len(s.Overrides) != 0 || s.Confirmed != 1 {
			t.Fatalf("round %d left %+v", round, s)
		}
	}
	t.Logf("serial orders observed: %v", orders)

	// Confirmation, rollback and a revocation race an override's expiry: even rounds start just after
	// the recorded instant, to which the gateway's clock is moved, odd rounds well before it.
	confirmed := int64(1)
	for round, expiryFirst := range []bool{true, false, true, false} {
		o := e.MustOverride(harness, gatewaytest.OperationContainment("read-b", 60), gatewaytest.RevisionTag(confirmed), fmt.Sprintf("race-expiring-%02d-x", round))
		_, activated := e.ProvisionalFrom(harness, upstreamCandidate(e), confirmed, 60, fmt.Sprintf("race-deadline-%02d", round))
		if round%2 == 1 {
			// The other candidate: back to the protected policy.
			e.Resolve(harness, "rollback", activated.Provisional, gatewaytest.RevisionTag(confirmed), fmt.Sprintf("race-reset-%02d-xxxxx", round))
			_, activated = e.ProvisionalFrom(harness, e.ProtectedPolicy(), confirmed, 60, fmt.Sprintf("race-deadline-b-%02d", round))
		}
		if expiryFirst {
			setOffset(t, offset, time.Until(o.Expires)+10*time.Millisecond)
		}
		var codes [3]int
		var outcomes [3]controller.Outcome
		concurrently(
			func() {
				codes[0], outcomes[0], _ = e.Resolve(harness, "confirm", activated.Provisional, gatewaytest.RevisionTag(confirmed), fmt.Sprintf("race-confirm-%02d-xxx", round))
			},
			func() {
				codes[1], outcomes[1], _ = e.Resolve(harness, "rollback", activated.Provisional, gatewaytest.RevisionTag(confirmed), fmt.Sprintf("race-rollback-%02d-xx", round))
			},
			func() {
				codes[2], outcomes[2], _ = revokeOverride(e, harness, o.Override, fmt.Sprintf("race-revoke-%02d-xxxx", round))
			},
		)
		gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the provisional base and override to end", func() bool { return e.Status().NotAfter.IsZero() })
		if s := e.Status(); s.Confirmed == activated.Provisional {
			confirmed = activated.Provisional
		}
		expired := codes[2] == http.StatusConflict && outcomes[2].Reason == "ALREADY_RESOLVED" && outcomes[2].Disposition == store.OverrideExpired
		revoked := codes[2] == http.StatusOK && outcomes[2].Disposition == store.OverrideRevoked
		if expired != expiryFirst || revoked == expiryFirst {
			t.Fatalf("round %d, expiry first %v: confirm %d, rollback %d, revocation %d %+v", round, expiryFirst, codes[0], codes[1], codes[2], outcomes[2])
		}
	}

	e.Stop()
	for _, a := range storedActivations(t, e.Database) {
		n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE kind IN ('cpa.confirm', 'cpa.rollback', 'cpa.timeout')
			AND outcome = 'committed' AND result_candidate = ?`, a.Candidate)
		if a.Disposition == "" || n != 1 {
			t.Fatalf("activation %+v has %d committed dispositions", a, n)
		}
	}
	for _, o := range storedOverrides(t, e.Database) {
		if o.Status == store.OverrideActive {
			t.Fatalf("override %+v still active", o)
		}
		if n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE outcome = 'committed' AND kind IN ('tpo.revoke', 'tpo.expire') AND id = ?`, o.Resolution); n != 1 {
			t.Fatalf("override %d has %d ending transitions", o.ID, n)
		}
	}
}

// A rate override applies to the provisional base too and keeps the
// counters across activation and rollback; an override that expired while
// the base was provisional is not restored by the rollback. Decisions are
// worked out by hand from the admission rule at a controlled limiter time.
func TestRateOverrideAcrossActivation(t *testing.T) {
	t.Parallel()
	ratePolicy := func(e *gatewaytest.Env) policy.Policy {
		p := e.ProtectedPolicy()
		gatewaytest.Operation(&p, "read-a").Rate = storetest.Rate(3, 60) // 3 per minute per subject
		return p
	}
	e, clock := newRateEnv(t, ratePolicy, base)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	candidate := upstreamCandidate(e)
	gatewaytest.Operation(&candidate, "read-a").Rate = storetest.Rate(3, 60)

	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 2); !statusesAre(got, http.StatusOK, http.StatusOK) {
		t.Fatalf("alice under the base: %v", got)
	}
	raise := e.MustOverride(harness, rateOverride(store.OverrideException, "read-a", 5, 600), `"r1"`, "rate-cpa-raise-0001")
	_, activated := e.ProvisionalFrom(harness, candidate, 1, 60, "rate-cpa-activate")
	// C=2 under the provisional base with the exception to 5: three more.
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 4); !statusesAre(got, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusTooManyRequests) {
		t.Fatalf("alice while provisional: %v", got)
	}
	if code, rolledBack, body := e.Resolve(harness, "rollback", activated.Provisional, `"r1"`, "rate-cpa-rollback-1"); code != http.StatusOK ||
		!strings.HasPrefix(rolledBack.Generation, fmt.Sprintf("r1+o%d-", raise.Override)) {
		t.Fatalf("rollback: %d %s", code, body)
	}
	// Same counter, same count 5: still refused, nothing granted back.
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusTooManyRequests) {
		t.Fatalf("alice after the rollback: %v", got)
	}
	if code, _, body := revokeOverride(e, harness, raise.Override, "rate-cpa-revoke-01"); code != http.StatusOK {
		t.Fatalf("revocation: %d %s", code, body)
	}

	// A fresh window; an exception that expires while provisional.
	clock.set(base + 180_000)
	short := e.MustOverride(harness, rateOverride(store.OverrideException, "read-a", 5, 60), `"r1"`, "rate-cpa-short-0001")
	_, activated = e.ProvisionalFrom(harness, candidate, 1, 300, "rate-cpa-activate-2")
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 4); !statusesAre(got, times(4, http.StatusOK)...) {
		t.Fatalf("alice under the short exception: %v", got)
	}
	setOffset(t, clock.wall, time.Until(short.Expires)+10*time.Millisecond)
	e.Get("/d") // refused before any quota; a request ends what the moved clock has passed
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the expiry", func() bool { return len(e.Status().Overrides) == 0 })
	// Base count 3 against C=4.
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusTooManyRequests) {
		t.Fatalf("alice after the expiry: %v", got)
	}
	if code, rolledBack, body := e.Resolve(harness, "rollback", activated.Provisional, `"r1"`, "rate-cpa-rollback-2"); code != http.StatusOK ||
		!strings.HasPrefix(rolledBack.Generation, "r1-") {
		t.Fatalf("rollback: %d %s", code, body)
	}
	if got := sendAs(e, "alice", http.MethodGet, "/a/x", "", 1); !statusesAre(got, http.StatusTooManyRequests) {
		t.Fatalf("alice after the second rollback: %v", got)
	}
	// bob, never counted, has the base's 3.
	if got := sendAs(e, "bob", http.MethodGet, "/a/x", "", 4); !statusesAre(got, http.StatusOK, http.StatusOK, http.StatusOK, http.StatusTooManyRequests) {
		t.Fatalf("bob: %v", got)
	}
}
