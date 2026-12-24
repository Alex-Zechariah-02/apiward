// Policy count checks against the deployment's capacity limits, the deny-all
// test, publication warnings, repeated question headers, the preflight
// rate rule's choice, and an access check's refusals and the checks it did not make.

package compile

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A policy one operation over the default ceiling is refused at the default
// and compiles when the deployment raises the ceiling.
func TestCountLimits(t *testing.T) {
	p := policy.Policy{SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9000"}}, APIs: []policy.API{{ID: "a", Upstream: "u"}}}
	for i := range policy.DefaultOperations + 1 {
		p.Operations = append(p.Operations, policy.Operation{ID: fmt.Sprintf("op%d", i), API: "a", Method: "GET",
			Target: fmt.Sprintf("/op%d", i), Access: "deny", Auth: "required"})
	}
	_, err := Compile(p, 1, time.Time{}, policy.Limits{})
	if refused, ok := errors.AsType[*policy.PolicyError](err); !ok || refused.Code != "LIMIT_EXCEEDED" || refused.Field != "operations" {
		t.Fatalf("at the default: %v, want LIMIT_EXCEEDED at operations", err)
	}
	if _, err := Compile(p, 1, time.Time{}, policy.Limits{Operations: policy.DefaultOperations + 1}); err != nil {
		t.Fatalf("with the raised ceiling: %v", err)
	}
}

// A permit on an operation whose access is deny admits nothing, so the policy
// stays deny-all; a permit on an allowed operation does not.
func TestDenyAllCountsAllowedPermits(t *testing.T) {
	p := policy.Policy{
		Operations: []policy.Operation{{ID: "x", Access: "deny"}, {ID: "y", Access: "deny"}},
		Permits:    []policy.Permit{{Role: "R", Operation: "x"}},
	}
	if !DenyAll(p) {
		t.Fatal("a permit on a denied operation made the policy admit traffic")
	}
	p.Operations[0].Access = "allow"
	if DenyAll(p) {
		t.Fatal("a permit on an allowed operation was not counted")
	}
}

// An allowed public operation admits requests with no permit at all, so its
// policy is not deny-all; an allowed operation that needs a token is not
// enough without a permit.
func TestDenyAllPublicOperation(t *testing.T) {
	p := policy.Policy{Operations: []policy.Operation{{ID: "x", Access: "allow", Auth: "required"}}}
	if !DenyAll(p) {
		t.Fatal("an allowed operation with no permit admitted traffic")
	}
	p.Operations[0].Auth = "none"
	if DenyAll(p) {
		t.Fatal("an allowed public operation was not counted")
	}
}

// The compiler warns of a prefix target without its exact path and of plain
// http to an address other than loopback, and of nothing else.
func TestWarnings(t *testing.T) {
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "near", Dial: "127.0.0.1:9"}, {ID: "far", URL: "http://192.0.2.10:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "near"}, {ID: "b", Upstream: "far"}},
		Operations: []policy.Operation{
			{ID: "alone", API: "a", Method: "GET", Target: "/a/*", Access: "deny", Auth: "none"},
			{ID: "paired", API: "a", Method: "GET", Target: "/p/*", Access: "deny", Auth: "none"},
			{ID: "pair", API: "a", Method: "GET", Target: "/p", Access: "deny", Auth: "none"},
			{ID: "far", API: "b", Method: "GET", Target: "/b", Access: "deny", Auth: "none"},
		},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	warnings := g.Warnings()
	if len(warnings) != 2 || !strings.HasPrefix(warnings[0], "target /a/* ") || !strings.HasPrefix(warnings[1], "upstreams[1].url ") {
		t.Fatalf("warnings %q", warnings)
	}
}

// Header names that differ only in letter case are one header, so a question
// naming both is refused rather than answered from either.
func TestQuestionRepeatedHeader(t *testing.T) {
	if _, field := NewQuestion("GET", "/a", "", map[string]string{"X-Tenant": "a", "x-tenant": "b"}, nil); field != "headers" {
		t.Fatalf("refused field %q, want headers", field)
	}
}

// The strictest public rate rule governs preflights even when the first public operation has none.
func TestPreflightRateFirstPublic(t *testing.T) {
	counted := &policy.RateRule{Algorithm: "sliding-window", Count: 4, WindowSeconds: 60, Key: "client_address"}
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u"}},
		Operations: []policy.Operation{
			{ID: "plain", API: "a", Method: "GET", Target: "/plain", Access: "allow", Auth: "none"},
			{ID: "counted", API: "a", Method: "GET", Target: "/counted", Access: "allow", Auth: "none", Rate: counted},
		},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	// The strictest public rate rule governs preflights, though the first
	// public operation has none: an API's preflights are never looser than
	// the requests they announce.
	for _, rule := range g.Rules() {
		if limit := rule.PreflightRate(); limit == nil || limit.Count() != counted.Count || limit.Window() != counted.WindowSeconds*1000 {
			t.Fatalf("%s: preflight rule %+v, want the 4 per 60 s rule", rule.Operation(), limit)
		}
	}
}

// An access check refuses as the request path does: a blocked account at the
// blocked check, a role without a permit at the role check.
func TestDecideRefusals(t *testing.T) {
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Roles:      []policy.Role{{ID: "READER"}, {ID: "OTHER"}},
		Operations: []policy.Operation{{ID: "read", API: "a", Method: "GET", Target: "/a/x", Access: "allow", Auth: "required"}},
		Permits:    []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		roles       []string
		blocked     bool
		allowed     bool
		check, code string
	}{
		{"permitted", []string{"READER"}, false, true, "", ""},
		{"no permit", []string{"OTHER"}, false, false, "role", "forbidden"},
		{"blocked", []string{"READER"}, true, false, "blocked", "account_blocked"},
	} {
		q, field := NewQuestion("GET", "/a/x", "", nil, tc.roles)
		if field != "" {
			t.Fatalf("%s: question refused at %s", tc.name, field)
		}
		a := g.Decide(q, func() bool { return tc.blocked })
		if a.Allowed != tc.allowed || a.Check != tc.check || a.Code != tc.code {
			t.Errorf("%s: allowed %v at %q with %q, want %v at %q with %q", tc.name, a.Allowed, a.Check, a.Code, tc.allowed, tc.check, tc.code)
		}
	}
}

// A request refused by both its address and its access is refused for the
// address, the first check of the request order.
func TestEnterChecksAddressFirst(t *testing.T) {
	t.Parallel()
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.LatestSchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "u", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "u", AllowAddresses: []string{"10.0.0.0/8"}}},
		Operations: []policy.Operation{
			{ID: "open", API: "a", Method: "GET", Target: "/open", Access: "allow", Auth: "none"},
			{ID: "shut", API: "a", Method: "GET", Target: "/shut", Access: "deny", Auth: "none"},
		},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	inside, outside := netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		path string
		addr netip.Addr
		want Code
	}{
		{"/open", inside, CodeNone},
		{"/open", outside, CodeAddress},
		{"/open", netip.Addr{}, CodeAddress},
		{"/shut", inside, CodeForbidden},
		{"/shut", outside, CodeAddress},
	} {
		_, rule, _ := g.Route(tc.path, "GET", Inbound{})
		if got := rule.Enter(tc.addr); got != tc.want {
			t.Errorf("%s from %v: %q, want %q", tc.path, tc.addr, got, tc.want)
		}
	}
}

// Each path through Decide reports the checks it did not make.
func TestDecideListsUncheckedSteps(t *testing.T) {
	t.Parallel()
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Roles: []policy.Role{{ID: "READER"}, {ID: "OTHER"}},
		Operations: []policy.Operation{
			{ID: "read", API: "a", Method: "GET", Target: "/a/x", Access: "allow", Auth: "required"},
			{ID: "open", API: "a", Method: "GET", Target: "/a/open", Access: "allow", Auth: "none"},
			{ID: "shut", API: "a", Method: "GET", Target: "/a/shut", Access: "deny", Auth: "required"},
		},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/a/none", []string{"address", "rate", "body"}},
		{"/a/x", []string{"address", "token", "rate", "body"}},
		{"/a/open", []string{"address", "rate", "body"}},
		{"/a/shut", []string{"address", "rate", "body"}},
	} {
		q, field := NewQuestion("GET", tc.path, "", nil, []string{"READER"})
		if field != "" {
			t.Fatalf("%s: question refused at %s", tc.path, field)
		}
		if got := g.Decide(q, func() bool { return false }).NotChecked; !slices.Equal(got, tc.want) {
			t.Errorf("%s: not checked %v, want %v", tc.path, got, tc.want)
		}
	}
}

// A checked question keeps the roles it was checked with: a caller that
// reuses its slice afterwards cannot change the answer.
func TestQuestionKeepsItsRoles(t *testing.T) {
	t.Parallel()
	g, err := Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Roles:      []policy.Role{{ID: "READER"}, {ID: "OTHER"}},
		Operations: []policy.Operation{{ID: "read", API: "a", Method: "GET", Target: "/a/x", Access: "allow", Auth: "required"}},
		Permits:    []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	roles := []string{"READER"}
	q, field := NewQuestion("GET", "/a/x", "", nil, roles)
	if field != "" {
		t.Fatalf("question refused at %s", field)
	}
	roles[0] = "OTHER"
	if a := g.Decide(q, func() bool { return false }); !a.Allowed {
		t.Fatalf("refused at %q with %q after the caller reused its roles", a.Check, a.Code)
	}
}

func TestQuestionRefusesInvalidRoleID(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"bad role", "role/1", "role\x00"} {
		if _, field := NewQuestion("GET", "/a/x", "", nil, []string{bad}); field != "roles" {
			t.Errorf("role %q: field %q, want roles", bad, field)
		}
	}
}
