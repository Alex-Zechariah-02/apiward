// Access questions: whether a described request would pass the checks that
// need neither live traffic nor a real body, answered by the same matching
// and permission code as real requests, in the request handler's order.

package compile

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Refusal codes the data plane answers and records, shared by the request
// pipeline, the access checker and the monitor's replay of recorded requests.
const (
	CodeBadRequest      = "bad_request"
	CodeUnavailable     = "gateway_unavailable"
	CodeNotFound        = "not_found"
	CodeMethod          = "method_not_allowed"
	CodeAddress         = "address_not_allowed"
	CodeForbidden       = "forbidden"
	CodeUnauthenticated = "unauthenticated"
	// CodeBlocked refuses an account on the blocked list.
	CodeBlocked   = "account_blocked"
	CodePreflight = "cors_preflight"
	CodeCORS      = "cors_refused"
)

// Bounds of the host and headers a question may give: a host name with a
// port, and as many headers as conditions allow, each as long as one.
const (
	maxQuestionHost    = maxDNS + len(":65535")
	maxQuestionHeaders = 2 * policy.MaxWhenHeaders
	maxQuestionValue   = maxHeaderValue
)

// Question is a checked request description. Only NewQuestion makes one,
// so every question has passed the request handler's own input checks.
type Question struct {
	method  string
	path    string
	inbound Inbound
	roles   []string
}

// NewQuestion checks a request description: the method, the path in the
// form the handler accepts, the roles standing for a verified token's, and
// the host and headers conditions select by. field names the refused input.
func NewQuestion(method, path, host string, headers map[string]string, roles []string) (q Question, field string) {
	if !policy.IsMethod(method) {
		return q, "method"
	}
	canonical, ok := checkedPath(path)
	if !ok {
		return q, "path"
	}
	if len(roles) > policy.MaxTokenRoles || slices.ContainsFunc(roles, func(role string) bool { return policy.CheckID(role, "roles") != nil }) {
		return q, "roles"
	}
	if len(host) > maxQuestionHost {
		return q, "host"
	}
	if len(headers) > maxQuestionHeaders {
		return q, "headers"
	}
	header := http.Header{}
	for name, value := range headers {
		// Names that differ only in letter case are one header; keeping either
		// would make the same question answer differently.
		_, repeated := header[http.CanonicalHeaderKey(name)]
		if name == "" || len(name) > policy.MaxHeaderName || len(value) > maxQuestionValue || repeated {
			return q, "headers"
		}
		header.Set(name, value)
	}
	return Question{method: method, path: canonical, inbound: Inbound{Host: host, Header: header}, roles: slices.Clone(roles)}, ""
}

// checkedPath applies the request handler's canonical-path check to a path
// given as text, so the same targets are refused before routing.
func checkedPath(text string) (string, bool) {
	if !strings.HasPrefix(text, "/") || strings.ContainsAny(text, "?#") {
		return "", false
	}
	parsed, err := url.ParseRequestURI(text)
	if err != nil {
		return "", false
	}
	return CanonicalPath(&http.Request{URL: parsed})
}

// Answer is a question's decision. Check and Code name the refusing check
// (route, access, blocked, role, forward) and its error code; both are empty
// when the request would be allowed.
type Answer struct {
	Allowed   bool
	Check     string
	Code      string
	Operation string // empty when no operation matched
	API       string
	Public    bool
	Forwarded string // the path an allowed request reaches its upstream with
	Roles     []string
	Ignored   []string
	// NotChecked lists the checks this answer could not make.
	NotChecked []string
}

// Decide answers q with g. blocked reports whether the account asked about
// is on the blocked list; it is asked only for a protected operation.
func (g *Generation) Decide(q Question, blocked func() bool) Answer {
	answer := Answer{Roles: []string{}, Ignored: []string{}, NotChecked: []string{"address", "rate", "body"}}
	refuse := func(check, code string) Answer {
		answer.Check, answer.Code = check, code
		return answer
	}
	_, rule, code := g.Route(q.path, q.method, q.inbound)
	if rule == nil {
		return refuse("route", code)
	}
	answer.Operation, answer.API, answer.Public = rule.Operation(), rule.API(), rule.Public()
	answer.NotChecked = []string{"address"}
	if !rule.Public() && rule.Permitted() {
		answer.NotChecked = append(answer.NotChecked, "token")
	}
	answer.NotChecked = append(answer.NotChecked, "rate", "body")
	// Module checks run only on a real request.
	if rule.hasChecks() {
		answer.NotChecked = append(answer.NotChecked, "modules")
	}
	if !rule.Permitted() {
		return refuse("access", CodeForbidden)
	}
	if !rule.Public() {
		// A real request also needs a valid token from the trusted issuer;
		// the roles asked about stand for its verified roles.
		roles, ignored, reason := g.Admit(q.roles, rule, blocked)
		answer.Roles, answer.Ignored = nonNil(roles), nonNil(ignored)
		// As the request handler reads it: any reason but a block is the role check's.
		switch reason {
		case "":
		case CodeBlocked:
			return refuse("blocked", reason)
		default:
			return refuse("role", CodeForbidden)
		}
	}
	destination, ok := rule.Destination(q.path)
	if !ok {
		return refuse("forward", "path_not_canonical")
	}
	answer.Allowed, answer.Forwarded = true, destination.Path()
	return answer
}

// Route is the request order's routing decision: code is "not_found" when
// no target matches the path, "method_not_allowed" when the target has no
// operation for the method (t is then set, for its Allow header), and empty
// when rule is selected.
func (g *Generation) Route(path, method string, in Inbound) (t *target, rule *Rule, code string) {
	t, rule = g.Match(path, method, in)
	switch {
	case t == nil:
		return nil, nil, CodeNotFound
	case rule == nil:
		return t, nil, CodeMethod
	}
	return t, rule, ""
}

// Admit is the request order's permission decision for an operation that
// is not public: asserted roles are kept only when declared, then a blocked
// account is refused before a missing permit. blocked reports whether the
// account is on the blocked list. reason is empty when admitted, else
// CodeBlocked or "no_permit".
func (g *Generation) Admit(asserted []string, rule *Rule, blocked func() bool) (roles, ignored []string, reason string) {
	roles, ignored, reason = g.Authorise(asserted, rule)
	if blocked() {
		return roles, ignored, CodeBlocked
	}
	return roles, ignored, reason
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
