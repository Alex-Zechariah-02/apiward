// A request view's recorded check results and the policy the request ran
// under, read back from the event's stage results and revision fields.

package monitor

import (
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
)

// CheckResults holds the result of each check a request view reports, in
// CheckNames order; the values are the audit stage results PASS, REJECT,
// FAIL, NE and NA.
type CheckResults struct {
	Ingress    string `json:"ingress"`
	Route      string `json:"route"`
	Access     string `json:"access"`
	Token      string `json:"token"`
	Blocked    string `json:"blocked"`
	Role       string `json:"role"`
	Rate       string `json:"rate"`
	Validation string `json:"validation"`
	Record     string `json:"record"`
}

// CheckNames returns the check names a view reports, in the order Values
// follows.
func CheckNames() []string {
	return []string{"ingress", "route", "access", "token", "blocked", "role", "rate", "validation", "record"}
}

// Values returns the check results in CheckNames order.
func (c CheckResults) Values() [9]string {
	return [9]string{c.Ingress, c.Route, c.Access, c.Token, c.Blocked, c.Role, c.Rate, c.Validation, c.Record}
}

// checksFrom reads a request event's recorded stage results into the checks
// a view reports; ok is false when the record kept no stage results at all,
// as an outcome record does not.
func checksFrom(event audit.Event) (CheckResults, bool) {
	empty := true
	for _, result := range event.Stages {
		if result != "" {
			empty = false
			break
		}
	}
	if empty {
		return CheckResults{}, false
	}
	result := func(stage int) string {
		if value := event.Stages[stage]; value != "" {
			return value
		}
		return audit.StageNotRun
	}
	checks := CheckResults{
		Ingress: result(audit.StageIngress),
		Route:   result(audit.StageRoute),
		Access:  result(audit.StageAccess),
		Token:   result(audit.StageJWT),
		Rate:    result(audit.StageRate),
		Record:  result(audit.StageAudit),
	}
	// Canonicalization is part of ingress: its refusal reports under
	// ingress when ingress itself passed.
	if canonical := result(audit.StageCanonical); checks.Ingress == audit.StagePass &&
		(canonical == audit.StageReject || canonical == audit.StageFail) {
		checks.Ingress = canonical
	}
	// Capture refusal (no active policy or held) reports under record,
	// matching entryStage.
	if capture := result(audit.StageCapture); checks.Record == audit.StageNotRun &&
		(capture == audit.StageReject || capture == audit.StageFail) {
		checks.Record = capture
	}
	// Body framing refuses before the schema check, so its result reports
	// under validation when it, not validation, settled the request.
	if checks.Validation = result(audit.StageBody); checks.Validation != audit.StageReject && checks.Validation != audit.StageFail {
		checks.Validation = result(audit.StageValidation)
	}
	switch rbac := result(audit.StageRBAC); rbac {
	case audit.StagePass, audit.StageNotApplicable, audit.StageNotRun:
		checks.Blocked, checks.Role = rbac, rbac
	default:
		// An Authorise-phase extension records its stop against StageRBAC;
		// preserve the built-in results instead of reporting the extension
		// stop as a role refusal.
		if moduleStopped(event.Modules) {
			if checks.Token == audit.StageNotApplicable {
				checks.Blocked, checks.Role = audit.StageNotApplicable, audit.StageNotApplicable
			} else {
				checks.Blocked, checks.Role = audit.StagePass, audit.StagePass
			}
		} else if event.Error == compile.CodeBlocked.String() || event.Reason == compile.CodeBlocked.String() || event.Error == compile.CodeUnavailable.String() {
			checks.Blocked, checks.Role = rbac, audit.StageNotRun
		} else {
			checks.Blocked, checks.Role = audit.StagePass, rbac
		}
	}
	return checks, true
}

// moduleStopped reports whether any extension module refused or failed.
func moduleStopped(modules map[string]string) bool {
	for _, result := range modules {
		if result == audit.StageReject || result == audit.StageFail {
			return true
		}
	}
	return false
}

// policyFrom reads the policy a request ran under: the recorded base
// revision and temporary rules, or on a record without them the generation
// label that names them. No policy gives a zero revision and no rules.
func policyFrom(event audit.Event) (int64, []int64) {
	if event.Revision > 0 {
		return event.Revision, slices.Sorted(slices.Values(event.Overrides))
	}
	if event.Generation != "" {
		if revision, overrides, ok := compile.ParseGeneration(event.Generation); ok {
			return revision, slices.Sorted(slices.Values(overrides))
		}
	}
	return 0, nil
}
