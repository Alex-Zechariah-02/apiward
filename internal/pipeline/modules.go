// The module runner: the checks of compiled-in modules run at their fixed
// phase; the module package registers the built-in controls.

package pipeline

import (
	"context"
	"iter"
	"net/http"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// phaseStage is the stage whose result a module refusal or failure of each
// phase is recorded at.
func phaseStage(phase module.Phase) int {
	return [...]int{
		module.Ingress:   audit.StageIngress,
		module.Identity:  audit.StageJWT,
		module.Authorise: audit.StageRBAC,
		module.Traffic:   audit.StageRate,
		module.Validate:  audit.StageValidation,
	}[phase]
}

// compileIngress compiles the checks of the Ingress modules, which take no
// policy settings, once for the handler.
func compileIngress(extensions []module.Control) ([]compile.ModuleCheck, error) {
	var out []compile.ModuleCheck
	for _, c := range extensions {
		if c.Info().Phase != module.Ingress {
			continue
		}
		check, err := compile.CompileModule(c, module.Operation{}, nil)
		if err != nil {
			return nil, err
		}
		if check != nil {
			out = append(out, compile.ModuleCheck{ID: c.Info().ID, Check: check})
		}
	}
	return out, nil
}

// moduleView is what a request has established so far, for module requests.
type moduleView struct {
	path  string
	rule  *compile.Rule // nil in the Ingress phase
	roles []string
}

// runModules runs the module checks of phase in ID order and records each
// result; a module without a check for the operation reads NA. It answers a
// refusal or failure itself and reports whether the request may continue.
func (h *Handler) runModules(q *request, r *http.Request, phase module.Phase, v moduleView) bool {
	if len(h.extensions) == 0 {
		return true
	}
	checks := slices.Values(h.ingress)
	if v.rule != nil {
		checks = v.rule.Checks(phase)
	}
	for _, info := range h.extensions {
		if info.Phase == phase && !hasCheck(checks, info.ID) {
			q.event.Modules[info.ID] = audit.StageNotApplicable
		}
	}
	stage := phaseStage(phase)
	if none(checks) {
		return true
	}
	// One phase is bounded by the data plane's write limit, past which no
	// answer could be written anyway; its checks share one copy of the header.
	ctx, cancel := context.WithTimeout(r.Context(), h.moduleTimeout)
	defer cancel()
	view := moduleRequest(q, r, v)
	for c := range checks {
		request := *view
		request.Roles = slices.Clone(view.Roles)
		result := h.runCheck(ctx, c, &request, q.event.RequestID)
		if ctx.Err() != nil && r.Context().Err() == nil {
			q.event.Modules[c.ID] = audit.StageFail
			q.fail(stage, "module "+c.ID+": the phase ran out of time")
			return false
		}
		switch {
		case result.Passed():
			q.event.Modules[c.ID] = audit.StagePass
		case result.Refused():
			q.event.Modules[c.ID] = audit.StageReject
			q.refuse(stage, audit.StageReject, result.Status(), result.Code(), result.Code())
			return false
		default:
			q.event.Modules[c.ID] = audit.StageFail
			q.fail(stage, "module "+c.ID+": "+result.Reason())
			return false
		}
	}
	return true
}

func hasCheck(checks iter.Seq[compile.ModuleCheck], id string) bool {
	for c := range checks {
		if c.ID == id {
			return true
		}
	}
	return false
}

// none reports whether checks yields nothing.
func none(checks iter.Seq[compile.ModuleCheck]) bool {
	for range checks {
		return false
	}
	return true
}

// moduleRequest builds the request view of one phase: a copy of the header,
// shared by the phase's checks, and the request's other values, which each
// check receives in its own copy. The bearer token is never included.
func moduleRequest(q *request, r *http.Request, v moduleView) *module.Request {
	header := r.Header.Clone()
	header.Del("Authorization")
	out := &module.Request{
		Method: r.Method, Path: v.path, ClientAddress: q.event.ClientAddress, Header: header,
		Subject: q.event.Subject, Roles: slices.Clone(v.roles),
	}
	if v.rule != nil {
		out.Operation, out.API = v.rule.Operation(), v.rule.API()
	}
	return out
}

// runCheck runs one check for the request with the given ID; a panic is
// logged and is a failure.
func (h *Handler) runCheck(ctx context.Context, c compile.ModuleCheck, r *module.Request, id string) (result module.Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			h.panics.report(c.ID, id, recovered)
			result = module.Fail("panic")
		}
	}()
	return c.Check.Check(ctx, r)
}
