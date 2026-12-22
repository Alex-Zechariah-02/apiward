// The request views: the compact entry the window keeps for each request and
// the secret-free projection the Admin API serves, built only when read.

package monitor

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// RequestView is the explicit, secret-free Admin API projection. Private audit
// envelopes and their future fields are never serialized to viewers.
type RequestView struct {
	RequestID     string    `json:"request_id"`
	Time          time.Time `json:"time"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Operation     *string   `json:"operation"`
	API           *string   `json:"api"`
	Subject       *string   `json:"subject"`
	Roles         []string  `json:"roles"`
	ClientAddress string    `json:"client_address"`
	Decision      string    `json:"decision"`
	Status        int       `json:"status"`
	Stage         string    `json:"stage"`
	Code          *string   `json:"code"`
	Generation    string    `json:"generation"`
	// Checks is nil when the record kept no stage results, Version when it
	// names no policy; TemporaryRules holds the sorted override IDs.
	Checks         *CheckResults `json:"checks"`
	Version        *int64        `json:"version"`
	TemporaryRules []int64       `json:"temporary_rules"`
	DurationMS     float64       `json:"duration_ms"`
	// Upstream names the upstream the request was bound to; ForwardedPath is
	// the path sent to it, only when the forward rule changed the path.
	Upstream      *string `json:"upstream"`
	ForwardedPath *string `json:"forwarded_path"`
	// Modules is present only in builds with modules other than the built-ins.
	Modules map[string]string `json:"modules,omitempty"`
	// Truncated says Path was cut to audit.MaxLoggedPath.
	Truncated bool `json:"path_truncated,omitempty"`
}

// The view decisions. Failed is the gateway's own error; UpstreamFailed a
// request whose upstream gave no complete answer; Unknown an admission
// reconciled after an unclean stop.
const (
	Allowed        string = "allowed"
	Refused        string = "refused"
	Failed         string = "failed"
	UpstreamFailed string = "upstream_failed"
	Unknown        string = "unknown"
)

// Decisions returns the view decisions a request list may be filtered by.
func Decisions() []string {
	return []string{Allowed, Refused, Failed, UpstreamFailed, Unknown}
}

// ValidDecision reports whether text is a view decision a request list may
// be filtered by.
func ValidDecision(text string) bool {
	return slices.Contains(Decisions(), text)
}

// keptPath is the longest path prefix an entry keeps: the displayed path's
// bound, or one byte beyond the longest target, which tells an exact match
// from a longer request (prefix matching needs no more).
const keptPath = max(audit.MaxLoggedPath, policy.MaxTargetLength+1)

// Entry is one request as the window keeps it: plain values, one allocation
// for its roles and one for its path, so recording builds no view. Fields
// hold the view's values; an empty string is a missing value.
type Entry struct {
	Time          time.Time
	DurationMS    float64
	RequestID     string
	Method        string
	Path          string // at most keptPath bytes
	Operation     string
	API           string
	Subject       string
	ClientAddress string
	Code          string
	Generation    string
	Upstream      string
	ForwardedPath string
	Decision      string // one of Decisions()
	Stage         string
	Status        int
	// roles holds the verified roles first, then the roles the active policy
	// dropped; verified counts the first.
	roles     []string
	verified  int
	modules   map[string]string
	sequence  uint64
	truncated bool
	// identityKnown: evaluated authentication, or no credential was supplied;
	// canonical: canonicalization passed, so the path can be matched again.
	identityKnown bool
	canonical     bool
	// checks holds the recorded check results when hasChecks; version and
	// overrides the base revision and temporary rules, sorted ascending.
	hasChecks bool
	checks    CheckResults
	version   int64
	overrides []int64
}

// newEntry keeps what the views need of a request's final event. Strings
// that may share a request's buffers (method, path) are copied, so a kept
// entry never holds a whole request line.
func newEntry(event audit.Event) Entry {
	entryDecision := decision(event.Decision)
	entryStage := stage(event.Stage, event.Error)
	if event.Kind == audit.RequestUnknown {
		entryDecision = Unknown
		if event.Stage == "" {
			entryStage = stageForward
		}
	}
	stored := event.Truncated || len(event.Path) > audit.MaxLoggedPath || len(event.ForwardedPath) > audit.MaxLoggedPath
	checks, hasChecks := checksFrom(event)
	version, overrides := policyFrom(event)
	e := Entry{
		Time: event.Time, DurationMS: event.DurationMS, RequestID: event.RequestID, Method: method(event.Method),
		Path: strings.Clone(audit.Cut(event.Path, keptPath)), Operation: event.Operation, API: event.API,
		Subject: event.Subject, ClientAddress: event.ClientAddress, Code: event.Error, Generation: event.Generation,
		Upstream: event.Upstream, Decision: entryDecision, Stage: entryStage, Status: event.Status,
		verified: len(event.Roles), modules: event.Modules, identityKnown: event.IdentityKnown(),
		canonical: event.Stages[audit.StageCanonical] == audit.StagePass,
		checks:    checks, hasChecks: hasChecks, version: version, overrides: overrides,
		// stored is the record's truncation flag; applying the read-back rule
		// to it makes a live view answer as its record will.
		truncated: len(event.Path) > audit.MaxLoggedPath || (stored && len(event.Path) >= audit.MaxLoggedPath),
	}
	if event.ForwardedPath != "" {
		e.ForwardedPath = strings.Clone(audit.Cut(event.ForwardedPath, audit.MaxLoggedPath))
	}
	if n := len(event.Roles) + len(event.IgnoredRoles); n > 0 {
		e.roles = append(append(make([]string, 0, n), event.Roles...), event.IgnoredRoles...)
	}
	return e
}

// method returns the registered methods as constants, so an entry does not
// keep the request line a method was cut from; others are copied.
func method(text string) string {
	for _, known := range [...]string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		if text == known {
			return known
		}
	}
	return strings.Clone(text)
}

func decision(recorded string) string {
	switch recorded {
	case audit.DecisionForwarded, audit.DecisionAllowed: // allowed: a CORS preflight the gateway answered
		return Allowed
	case audit.DecisionUpstream:
		return UpstreamFailed
	case audit.DecisionFailed:
		return Failed
	case audit.DecisionUnknown:
		return Unknown
	default:
		return Refused
	}
}

// The wire stage names a view's Stage field holds; the Dashboard's decoders
// know them by these strings.
const (
	stageRoute      = "route"
	stageAccess     = "access"
	stageToken      = "token"
	stageBlocked    = "blocked"
	stagePermit     = "permit"
	stageRate       = "rate"
	stageValidation = "validation"
	stageRecord     = "record"
	stageForward    = "forward"
)

// Stages returns the wire stage names a view's Stage field holds.
func Stages() []string {
	return []string{stageRoute, stageAccess, stageToken, stageBlocked, stagePermit, stageRate, stageValidation, stageRecord, stageForward}
}

func stage(recorded, code string) string {
	switch recorded {
	case audit.StageName(audit.StageForward), audit.StageName(audit.StageBind):
		return stageForward
	case audit.StageName(audit.StageAccess):
		return stageAccess
	case audit.StageName(audit.StageJWT):
		return stageToken
	case audit.StageName(audit.StageRBAC):
		if code == compile.CodeBlocked.String() {
			return stageBlocked
		}
		return stagePermit
	case audit.StageName(audit.StageRate):
		return stageRate
	case audit.StageName(audit.StageBody), audit.StageName(audit.StageValidation), audit.StageName(audit.StageIngress), audit.StageName(audit.StageCanonical):
		return stageValidation
	case audit.StageName(audit.StageAudit), audit.StageName(audit.StageCapture):
		return stageRecord
	default:
		return stageRoute
	}
}

// View is the secret-free view of a request's final audit event, shared
// by the live views and the security log search so both show the same fields.
func View(event audit.Event) RequestView {
	e := newEntry(event)
	return e.View()
}

// View projects the entry for a reader; the roles and path are copied, so
// the reader may keep the view.
func (e *Entry) View() RequestView {
	view := RequestView{
		RequestID: e.RequestID, Time: e.Time, Method: e.Method, Path: audit.Cut(e.Path, audit.MaxLoggedPath),
		Operation: OptionalString(e.Operation), API: OptionalString(e.API), Subject: OptionalString(e.Subject),
		Roles: append([]string{}, e.roles[:e.verified]...), ClientAddress: e.ClientAddress, Decision: e.Decision,
		Status: e.Status, Stage: e.Stage, Code: OptionalString(e.Code), Generation: e.Generation, DurationMS: e.DurationMS,
		Upstream: OptionalString(e.Upstream), ForwardedPath: OptionalString(e.ForwardedPath), Modules: maps.Clone(e.modules), Truncated: e.truncated,
		TemporaryRules: append([]int64{}, e.overrides...),
	}
	if e.hasChecks {
		checks := e.checks
		view.Checks = &checks
	}
	if e.version > 0 {
		version := e.version
		view.Version = &version
	}
	return view
}

// Sequence is the request's position in the window, for paging.
func (e *Entry) Sequence() uint64 { return e.sequence }

func OptionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

// Observed is a retained request with what an impact preview replays.
type Observed struct {
	RequestView
	sequence      uint64
	assertedRoles []string // verified assertions, including roles dropped by the active policy, sorted
	identityKnown bool
	// routingPath is separate from the displayed path; empty means
	// canonicalization did not pass.
	routingPath string
}

func (e *Entry) observed() Observed {
	o := Observed{RequestView: e.View(), sequence: e.sequence, assertedRoles: slices.Sorted(slices.Values(e.roles)), identityKnown: e.identityKnown}
	if o.assertedRoles == nil {
		o.assertedRoles = []string{}
	}
	if e.canonical {
		o.routingPath = e.Path
	}
	return o
}

// Sequence is the request's position in the window, for paging.
func (e Observed) Sequence() uint64 { return e.sequence }

// ClaimedRoles are the verified role assertions, including roles the active
// policy dropped.
func (e Observed) ClaimedRoles() []string { return e.assertedRoles }

// Allowed reports whether an entry was admitted and answered: traffic
// failures are refusals from the caller's perspective, while request views
// keep the distinction between a refusal and a failure.
func (e *Entry) Allowed() bool {
	return e.Decision == Allowed && e.Status >= http.StatusOK
}
