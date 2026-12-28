// The view carries the recorded check results and the policy identity.

package monitor

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

func TestViewCarriesChecksAndPolicy(t *testing.T) {
	t.Parallel()
	withStages := func(stages map[int]string) audit.Event {
		var e audit.Event
		for stage, result := range stages {
			e.Stages[stage] = result
		}
		return e
	}
	allPass := audit.Event{}
	for i := range allPass.Stages {
		allPass.Stages[i] = audit.StagePass
	}
	for _, tc := range []struct {
		name   string
		event  audit.Event
		code   string
		reason string
		want   CheckResults
	}{
		{"public allowed", withStages(map[int]string{
			audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
			audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
			audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StageNotApplicable,
			audit.StageRBAC: audit.StageNotApplicable, audit.StageRate: audit.StagePass,
			audit.StageBody: audit.StagePass, audit.StageValidation: audit.StageNotApplicable,
			audit.StageAudit: audit.StagePass, audit.StageBind: audit.StagePass,
		}), "", "", CheckResults{
			Ingress: audit.StagePass, Route: audit.StagePass, Access: audit.StagePass,
			Token: audit.StageNotApplicable, Blocked: audit.StageNotApplicable, Role: audit.StageNotApplicable,
			Rate: audit.StagePass, Validation: audit.StageNotApplicable, Record: audit.StagePass,
		}},
		{"authenticated allowed", allPass, "", "", CheckResults{
			Ingress: audit.StagePass, Route: audit.StagePass, Access: audit.StagePass,
			Token: audit.StagePass, Blocked: audit.StagePass, Role: audit.StagePass,
			Rate: audit.StagePass, Validation: audit.StagePass, Record: audit.StagePass,
		}},
		{"rate refused", withStages(map[int]string{
			audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
			audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
			audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StagePass,
			audit.StageRBAC: audit.StagePass, audit.StageRate: audit.StageReject,
		}), "rate_limited", "quota_exceeded", CheckResults{
			Ingress: audit.StagePass, Route: audit.StagePass, Access: audit.StagePass,
			Token: audit.StagePass, Blocked: audit.StagePass, Role: audit.StagePass,
			Rate: audit.StageReject, Validation: audit.StageNotRun, Record: audit.StageNotRun,
		}},
		{"blocked account", withStages(map[int]string{
			audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
			audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
			audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StagePass,
			audit.StageRBAC: audit.StageReject,
		}), compile.CodeBlocked.String(), compile.CodeBlocked.String(), CheckResults{
			Ingress: audit.StagePass, Route: audit.StagePass, Access: audit.StagePass,
			Token: audit.StagePass, Blocked: audit.StageReject, Role: audit.StageNotRun,
			Rate: audit.StageNotRun, Validation: audit.StageNotRun, Record: audit.StageNotRun,
		}},
		{"role forbidden", withStages(map[int]string{
			audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
			audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
			audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StagePass,
			audit.StageRBAC: audit.StageReject,
		}), compile.CodeForbidden.String(), "no_permit", CheckResults{
			Ingress: audit.StagePass, Route: audit.StagePass, Access: audit.StagePass,
			Token: audit.StagePass, Blocked: audit.StagePass, Role: audit.StageReject,
			Rate: audit.StageNotRun, Validation: audit.StageNotRun, Record: audit.StageNotRun,
		}},
	} {
		tc.event.Error, tc.event.Reason = tc.code, tc.reason
		got := View(tc.event).Checks
		if got == nil || got.Values() != tc.want.Values() {
			t.Errorf("%s: checks %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if !slices.Equal(CheckNames(), []string{"ingress", "route", "access", "token", "blocked", "role", "rate", "validation", "record"}) {
		t.Errorf("CheckNames: %v", CheckNames())
	}

	// Authorise-phase extension refusals/failures leave built-in blocked and
	// role checks accurate rather than fabricating a role refusal.
	pubMod := withStages(map[int]string{
		audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
		audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
		audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StageNotApplicable,
		audit.StageRBAC: audit.StageReject,
	})
	pubMod.Modules = map[string]string{"authorise_a": audit.StageReject}
	if got := View(pubMod).Checks; got == nil || got.Blocked != audit.StageNotApplicable || got.Role != audit.StageNotApplicable {
		t.Errorf("public authorise module refusal: checks %+v, want blocked/role NA", got)
	}
	authMod := withStages(map[int]string{
		audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StagePass,
		audit.StageCanonical: audit.StagePass, audit.StageRoute: audit.StagePass,
		audit.StageAccess: audit.StagePass, audit.StageJWT: audit.StagePass,
		audit.StageRBAC: audit.StageFail,
	})
	authMod.Modules = map[string]string{"authorise_a": audit.StageFail}
	if got := View(authMod).Checks; got == nil || got.Blocked != audit.StagePass || got.Role != audit.StagePass {
		t.Errorf("authenticated authorise module failure: checks %+v, want blocked/role PASS", got)
	}
	// Cold-start capture refusal (no active policy) reports under record,
	// with routing and later checks not reached.
	coldStart := withStages(map[int]string{
		audit.StageIngress: audit.StagePass, audit.StageCapture: audit.StageReject,
	})
	if got := View(coldStart).Checks; got == nil || got.Ingress != audit.StagePass || got.Route != audit.StageNotRun || got.Record != audit.StageReject {
		t.Errorf("cold-start capture refusal: checks %+v, want ingress PASS, route NE, record REJECT", got)
	}

	// A recorded revision and overrides name the policy; the rules sort.
	view := View(audit.Event{Revision: 7, Overrides: []int64{9, 3, 5}})
	if view.Version == nil || *view.Version != 7 || !slices.Equal(view.TemporaryRules, []int64{3, 5, 9}) {
		t.Errorf("revision 7 overrides [9 3 5]: version %v rules %v", view.Version, view.TemporaryRules)
	}
	// A record written before revisions parses the generation label, which
	// names the same revision and rules; it kept no stage results.
	legacy := View(audit.Event{Generation: "r5+o9.3-abcdef123456"})
	if legacy.Checks != nil || legacy.Version == nil || *legacy.Version != 5 || !slices.Equal(legacy.TemporaryRules, []int64{3, 9}) {
		t.Errorf("legacy generation: checks %v version %v rules %v", legacy.Checks, legacy.Version, legacy.TemporaryRules)
	}
	// No policy: version absent and the rules list empty but present.
	bare := View(audit.Event{})
	if bare.Version != nil || bare.TemporaryRules == nil || len(bare.TemporaryRules) != 0 {
		t.Errorf("no policy: version %v rules %v", bare.Version, bare.TemporaryRules)
	}
	encoded, err := json.Marshal(bare)
	if err != nil || !strings.Contains(string(encoded), `"temporary_rules":[]`) {
		t.Errorf("no policy encoded: %s (%v)", encoded, err)
	}

	// decodeRecord reads the stage results the record type used to skip.
	recorded := audit.Event{RequestID: "r-decode", Schema: audit.EventSchema}
	recorded.Stages[audit.StageJWT] = audit.StageReject
	line, err := json.Marshal(recorded)
	if err != nil {
		t.Fatal(err)
	}
	var decoded audit.Event
	ok := decodeRecord(line, &decoded)
	if !ok || decoded.Stages[audit.StageJWT] != audit.StageReject {
		t.Fatalf("decodeRecord: ok %t stages %v", ok, decoded.Stages)
	}
	if got := View(decoded).Checks; got == nil || got.Token != audit.StageReject {
		t.Fatalf("decoded view checks: %+v", got)
	}
}
