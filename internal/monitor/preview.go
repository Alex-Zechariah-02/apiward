// How a recent request would be decided under another generation, for
// impact previews.

package monitor

import (
	"net/netip"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// Gap is why a request could not be decided again.
type Gap uint8

const (
	GapNone Gap = iota
	// GapIdentity: its sign-in was never checked.
	GapIdentity
	// GapRequest: the decision needs a part of the request that events do not
	// keep, the host or headers of a condition or what a preflight asked about.
	GapRequest
)

// PreviewDecision shares canonical matching and permit evaluation with the
// request pipeline. It deliberately does not touch counters or validate bodies.
func PreviewDecision(g *compile.Generation, event Observed) (decision, code, operation string, gap Gap) {
	if event.routingPath == "" {
		return Refused, compile.CodeBadRequest.String(), "", GapNone
	}
	// Where g answers preflights, the answer needs the method that this one
	// asked about, whatever refused it at the time: its origin, the address
	// list or the preflight rate. Elsewhere it is an ordinary OPTIONS request.
	if event.preflight {
		if _, api := g.Preflight(event.routingPath, "", compile.Inbound{}); api != nil {
			return "", "", "", GapRequest
		}
	}
	// Events keep neither host nor headers, so conditions cannot be replayed.
	if g.Conditioned(event.routingPath, event.Method) {
		return "", "", "", GapRequest
	}
	_, rule, refusal := g.Route(event.routingPath, event.Method, compile.Inbound{})
	if rule == nil {
		return Refused, refusal.String(), "", GapNone
	}
	addr, err := netip.ParseAddr(event.ClientAddress)
	if err != nil {
		addr = netip.Addr{} // no allow list admits the zero Addr
	}
	if entry := rule.Enter(addr); entry != compile.CodeNone {
		return Refused, entry.String(), rule.Operation(), GapNone
	}
	if !rule.Public() {
		if !event.identityKnown {
			return "", "", rule.Operation(), GapIdentity
		}
		if event.Subject == nil {
			return Refused, compile.CodeUnauthenticated.String(), rule.Operation(), GapNone
		}
		blocked := func() bool { return event.Stage == "blocked" }
		switch _, _, reason := g.Admit(event.assertedRoles, rule, blocked); reason {
		case "":
		case compile.CodeBlocked.String():
			return Refused, reason, rule.Operation(), GapNone
		default:
			return Refused, compile.CodeForbidden.String(), rule.Operation(), GapNone
		}
	}
	return Allowed, "", rule.Operation(), GapNone
}
