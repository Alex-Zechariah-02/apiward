// How a recent request would be decided under another generation, for
// impact previews.

package monitor

import (
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// PreviewDecision shares canonical matching and permit evaluation with the
// request pipeline. It deliberately does not touch counters or validate bodies.
func PreviewDecision(g *compile.Generation, event Observed) (decision, code, operation string, known bool) {
	if event.routingPath == "" {
		return Refused, compile.CodeBadRequest.String(), "", true
	}
	// A preflight's event does not keep the method it asked about.
	if event.Code != nil && (*event.Code == compile.CodePreflight.String() || *event.Code == compile.CodeCORS.String()) {
		return "", "", "", false
	}
	// Events keep neither host nor headers, so conditions cannot be replayed.
	if g.Conditioned(event.routingPath, event.Method) {
		return "", "", "", false
	}
	_, rule, refusal := g.Route(event.routingPath, event.Method, compile.Inbound{})
	if rule == nil {
		return Refused, refusal.String(), "", true
	}
	if !rule.AddressAllowed(event.ClientAddress) {
		return Refused, compile.CodeAddress.String(), rule.Operation(), true
	}
	if !rule.Permitted() {
		return Refused, compile.CodeForbidden.String(), rule.Operation(), true
	}
	if !rule.Public() {
		if !event.identityKnown {
			return "", "", rule.Operation(), false
		}
		if event.Subject == nil {
			return Refused, compile.CodeUnauthenticated.String(), rule.Operation(), true
		}
		if event.Stage == "blocked" {
			return Refused, compile.CodeBlocked.String(), rule.Operation(), true
		}
		if _, _, reason := g.Authorise(event.assertedRoles, rule); reason != "" {
			return Refused, compile.CodeForbidden.String(), rule.Operation(), true
		}
	}
	return Allowed, "", rule.Operation(), true
}
