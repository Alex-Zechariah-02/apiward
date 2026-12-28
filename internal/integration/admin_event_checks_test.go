// Check results and policy facts in the request views: /admin/events and
// /admin/security-log agree on each request's checks, the base revision and
// the temporary rules it ran under, in JSON and in the CSV export.

package integration

import (
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// requestView returns the one request view endpoint answers for ref.
func requestView(e *gatewaytest.Env, s gatewaytest.AdminSession, endpoint, ref string) map[string]any {
	e.T.Helper()
	var code int
	var body string
	// A view shows a record once its sync has ended.
	gatewaytest.WaitFor(e.T, time.Now().Add(10*time.Second), ref+" in "+endpoint, func() bool {
		code, body, _ = e.As(s, http.MethodGet, endpoint+"?ref="+ref, "")
		return strings.Contains(body, `"request_id":"`+ref)
	})
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 1 {
		e.T.Fatalf("%s?ref=%s: %d %s", endpoint, ref, code, body)
	}
	return page.Items[0]
}

// checkView requires item's checks to equal want, its version to name the
// seeded base revision, and its temporary rules to be exactly ids.
func checkView(e *gatewaytest.Env, item map[string]any, want map[string]any, ids ...int64) {
	e.T.Helper()
	checks, checksOK := item["checks"].(map[string]any)
	rules, rulesOK := item["temporary_rules"].([]any)
	if !checksOK || !maps.Equal(checks, want) || item["version"] != float64(1) || !rulesOK || len(rules) != len(ids) {
		e.T.Fatalf("view %v, want checks %v, version 1, temporary_rules %v", item, want, ids)
	}
	for i, id := range ids {
		if rules[i] != float64(id) {
			e.T.Fatalf("view %v: temporary_rules[%d] is %v, want %d", item, i, rules[i], id)
		}
	}
}

// The final record of a request carries its stage results and the policy it
// ran under, so both request views report its checks, the base revision and
// the overrides in force: a public request, an authenticated one within its
// quota, one refused by the rate rule, and one admitted under a rate
// exception.
func TestEventViewsCarryCheckResults(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	p := e.ProtectedPolicy()
	p.Operations = append(p.Operations, policy.Operation{ID: "pub", API: "a", Method: "GET", Target: "/a/pub", Access: "allow", Auth: "none"})
	for i := range p.Operations {
		if p.Operations[i].ID == "read-a" {
			p.Operations[i].Rate = storetest.Rate(1, 60)
		}
	}
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	bob := []string{"Authorization", "Bearer " + gatewaytest.Issuer.TokenFor(t, "bob")}
	public, _ := e.Exchange(http.MethodGet, "/a/pub", "", "")
	allowed, _ := e.Exchange(http.MethodGet, "/a/x", "", "", bob...)
	refused, _ := e.Exchange(http.MethodGet, "/a/x", "", "", bob...)
	if public.StatusCode != http.StatusOK || allowed.StatusCode != http.StatusOK || refused.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("statuses: public %d, allowed %d, refused %d", public.StatusCode, allowed.StatusCode, refused.StatusCode)
	}
	publicRef := public.Header.Get("X-Request-Id")
	allowedRef := allowed.Header.Get("X-Request-Id")
	refusedRef := refused.Header.Get("X-Request-Id")
	// The audit writer is asynchronous: a forwarded request leaves two
	// records (admitted and forwarded), a refused one leaves one.
	e.RequestEvents(publicRef, 2)
	e.RequestEvents(allowedRef, 2)
	e.RequestEvents(refusedRef, 1)

	pass, na, ne := audit.StagePass, audit.StageNotApplicable, audit.StageNotRun
	checkBoth := func(ref string, want map[string]any, ids ...int64) {
		for _, endpoint := range []string{"/admin/events", "/admin/security-log"} {
			checkView(e, requestView(e, admin, endpoint, ref), want, ids...)
		}
	}
	checkBoth(publicRef, map[string]any{
		"ingress": pass, "route": pass, "access": pass,
		"token": na, "blocked": na, "role": na,
		"rate": na, "validation": na, "record": pass,
	})
	allowedChecks := map[string]any{
		"ingress": pass, "route": pass, "access": pass,
		"token": pass, "blocked": pass, "role": pass,
		"rate": pass, "validation": na, "record": pass,
	}
	checkBoth(allowedRef, allowedChecks)
	checkBoth(refusedRef, map[string]any{
		"ingress": pass, "route": pass, "access": pass,
		"token": pass, "blocked": pass, "role": pass,
		"rate": audit.StageReject, "validation": ne, "record": ne,
	})

	// Under a rate exception the same request is admitted again, and its
	// view names the override: the version stays the seeded revision.
	created := e.MustOverride(admin, rateOverride(store.OverrideException, "read-a", 5, 600), gatewaytest.RevisionTag(1), "event-checks-raise")
	overridden, _ := e.Exchange(http.MethodGet, "/a/x", "", "", bob...)
	if overridden.StatusCode != http.StatusOK {
		t.Fatalf("request under the rate exception: %d", overridden.StatusCode)
	}
	overrideRef := overridden.Header.Get("X-Request-Id")
	e.RequestEvents(overrideRef, 2)
	checkBoth(overrideRef, allowedChecks, created.Override)

	// A CSV row ends with the check results in ingress-to-record order, the
	// version and the space-joined rule IDs.
	checks := strings.Join([]string{pass, pass, pass, pass, pass, pass, pass, na, pass}, " ")
	suffix := "," + checks + ",1," + strconv.FormatInt(created.Override, 10)
	code, csvBody, _ := e.As(admin, http.MethodGet, "/admin/security-log?format=csv&ref="+overrideRef, "")
	if code != http.StatusOK || !strings.Contains(csvBody, suffix) {
		t.Fatalf("csv row for %s: %d %s", overrideRef, code, csvBody)
	}
}
