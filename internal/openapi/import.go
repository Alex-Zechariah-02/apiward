// Import: a description plus a base policy in, a compiled candidate policy and its report out.

package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// DefaultBodyBytes is the body limit given to imported operations unless
// the caller sets one; it is reported as assumed.
const DefaultBodyBytes = 16384

// Only 3.0.x and 3.1.x are mapped, the versions whose rules the import applies.
var supportedVersion = regexp.MustCompile(`^3\.[01]\.[0-9]+$`)
var errPaths = errors.New("the paths member is not an object")

// Options are the administrator's choices for one import.
type Options struct {
	API          string        // the API to create or replace
	Upstream     string        // an upstream of Base that serves the API
	Base         policy.Policy // the policy the result is built on
	MaxBodyBytes int64         // body limit of body rules without x-apiward-max-bytes
	WithPermits  bool          // read x-apiward-roles into permits
	Limits       policy.Limits // the deployment's capacity limits; zero members take the defaults
}

func (o Options) check() error {
	if policy.CheckID(o.API, "api") != nil {
		return importError{code: codeAPI, err: fmt.Errorf("api %q is not a valid identifier", policy.Clip(o.API))}
	}
	if !slices.ContainsFunc(o.Base.Upstreams, func(u policy.Upstream) bool { return u.ID == o.Upstream }) {
		return importError{code: codeUpstream, err: fmt.Errorf("upstream %q is not in the base policy", policy.Clip(o.Upstream))}
	}
	if o.MaxBodyBytes < 1 || o.MaxBodyBytes > policy.MaxBodyLimit {
		return importError{code: codeBodyLimit, err: fmt.Errorf("max-body-bytes must be 1 to %d", policy.MaxBodyLimit)}
	}
	return nil
}

// Import maps a description onto the base policy. It returns the result,
// which the real decoder and compiler have accepted, and the report; or an
// error, in which case nothing may be written. It has no side effects.
func Import(spec []byte, format Format, options Options) (policy.Policy, *Report, error) {
	value, err := decode(spec, format)
	if err != nil {
		return policy.Policy{}, nil, err
	}
	root, ok := value.(map[string]any)
	if !ok {
		return policy.Policy{}, nil, importError{code: codeRoot, err: errors.New("the description is not a JSON object")}
	}
	if err := options.check(); err != nil {
		return policy.Policy{}, nil, err
	}
	if options.Limits, err = options.Limits.Resolve(); err != nil {
		return policy.Policy{}, nil, err
	}
	result, report, err := assemble(root, format, options)
	if err != nil {
		return policy.Policy{}, nil, err
	}
	if err := compiles(result, options.Limits); err != nil {
		return policy.Policy{}, nil, err
	}
	return result, report, nil
}

// assemble maps every operation onto the base without the API being
// replaced and returns the result before the whole-policy checks.
func assemble(root map[string]any, format Format, options Options) (policy.Policy, *Report, error) {
	version, versionOK := root["openapi"].(string)
	if !versionOK || !supportedVersion.MatchString(version) {
		return policy.Policy{}, nil, importError{code: codeVersion, err: fmt.Errorf("unsupported openapi version %q: 3.0.x or 3.1.x is required", policy.Clip(version))}
	}
	// OpenAPI 3.1 lets paths be absent; present, it is an object. Read as
	// empty, a malformed one would replace the API's operations with none.
	var paths map[string]any
	if value, present := root["paths"]; present {
		var isObject bool
		paths, isObject = value.(map[string]any)
		if !isObject {
			return policy.Policy{}, nil, errPaths
		}
	}
	settings, err := settingsOf(root)
	if err != nil {
		return policy.Policy{}, nil, err
	}
	report := newReport(format, options.API)
	report.Limits = limitsOf(options.Limits)
	report.AppliedSettings = settingNames(settings)
	report.SpecVersion = version
	var info map[string]any
	if value, present := root["info"]; present {
		var isObject bool
		info, isObject = value.(map[string]any)
		if !isObject {
			return policy.Policy{}, nil, importError{code: codeInfo, err: errors.New("the info member is not an object")}
		}
	}
	report.DescriptionVersion = policy.Clip(descriptionVersion(info["version"]))
	m := &mapper{root: root, options: options, settings: settings, report: report, ignored: map[string]bool{}}
	found := m.operations(paths)

	result := replaceAPI(options, settings, report)
	for _, c := range m.crossCheck(found, result.Operations) {
		accept(c, &result, report)
	}
	for name := range m.ignored {
		report.Ignored = append(report.Ignored, name)
	}
	slices.Sort(report.Ignored)
	slices.Sort(report.ScopesNotMapped)
	report.ScopesNotMapped = slices.Compact(report.ScopesNotMapped)
	return result, report, nil
}

// replaceAPI copies the base without the API being imported, its
// operations, and the permits that name them; each removal is reported. The
// API is added again with the description's settings (forward rule, browser
// access, response headers, address allow list), or none.
func replaceAPI(options Options, settings policy.API, report *Report) policy.Policy {
	base := options.Base
	result := base
	result.Upstreams = slices.Clone(base.Upstreams)
	result.Roles = slices.Clone(base.Roles)
	result.APIs = nil
	for _, api := range base.APIs {
		if api.ID == options.API {
			report.ReplacedSettings = replacedSettings(api, settings)
			if api.Upstream != options.Upstream {
				report.ReplacedSettings = append(report.ReplacedSettings, "upstream")
			}
			continue
		}
		result.APIs = append(result.APIs, api)
	}
	settings.ID, settings.Upstream = options.API, options.Upstream
	result.APIs = append(result.APIs, settings)
	removed := map[string]bool{}
	result.Operations = nil
	for _, op := range base.Operations {
		if op.API == options.API {
			removed[op.ID] = true
			report.RemovedOperations = append(report.RemovedOperations, op.ID)
			continue
		}
		result.Operations = append(result.Operations, op)
	}
	result.Permits = nil
	for _, permit := range base.Permits {
		if removed[permit.Operation] {
			report.RemovedPermits = append(report.RemovedPermits, Permit{Role: permit.Role, Operation: permit.Operation})
			continue
		}
		result.Permits = append(result.Permits, permit)
	}
	return result
}

// crossCheck refuses every operation whose identifier is shared, or that
// collides on its method and target with another candidate or a kept base
// operation as the compiler judges it (compile.WhenCollide). It returns the
// candidates left.
func (m *mapper) crossCheck(found []*candidate, kept []policy.Operation) []*candidate {
	ids := map[string]int{}
	routes := map[string][]policy.Operation{}
	for _, op := range kept {
		ids[op.ID]++
		key := op.Method + " " + op.Target
		routes[key] = append(routes[key], op)
	}
	for _, c := range found {
		ids[c.op.ID]++
		key := c.op.Method + " " + c.op.Target
		routes[key] = append(routes[key], c.op)
	}
	var accepted []*candidate
	for _, c := range found {
		key := c.op.Method + " " + c.op.Target
		overlaps := 0
		for _, op := range routes[key] {
			if compile.WhenCollide(op.When, c.op.When) {
				overlaps++
			}
		}
		switch {
		case ids[c.op.ID] > 1:
			m.refuse(c.entry.Method, c.entry.Path, refuse(CodeDuplicateID, "", "Another operation has the identifier %s.", c.op.ID))
		case overlaps > 1:
			m.refuse(c.entry.Method, c.entry.Path, refuse(CodeTargetCollision, "", "Another operation maps to %s %s.", c.op.Method, policy.Clip(c.op.Target)))
		default:
			accepted = append(accepted, c)
		}
	}
	return accepted
}

// accept adds a checked operation to the result and its entries to the report.
func accept(c *candidate, result *policy.Policy, report *Report) {
	result.Operations = append(result.Operations, c.op)
	if c.widened {
		report.Widened = append(report.Widened, c.entry)
	} else {
		report.Mapped = append(report.Mapped, c.entry)
	}
	if c.op.Auth == policy.AuthRequired && len(c.roles) == 0 {
		report.NeedsPermissions = append(report.NeedsPermissions, c.op.ID)
	}
	for _, role := range c.roles {
		result.Permits = append(result.Permits, policy.Permit{Role: role, Operation: c.op.ID})
		report.AddedPermits = append(report.AddedPermits, Permit{Role: role, Operation: c.op.ID})
		if !slices.ContainsFunc(result.Roles, func(r policy.Role) bool { return r.ID == role }) {
			result.Roles = append(result.Roles, policy.Role{ID: role})
		}
	}
	report.Assumed = append(report.Assumed, c.assumed...)
	report.Changed = append(report.Changed, c.changed...)
	report.NotEnforced = append(report.NotEnforced, c.notEnforced...)
	report.AnnotationsRemoved = append(report.AnnotationsRemoved, c.annotations...)
	report.ScopesNotMapped = append(report.ScopesNotMapped, c.scopes...)
}

// replacedSettings names the settings of the API being replaced that the
// description removes or changes, so a re-import never drops one silently.
func replacedSettings(old, settings policy.API) []string {
	names := []string{}
	for _, s := range apiFields() {
		before := fieldValue(&old, s.field)
		if !before.IsNil() && !reflect.DeepEqual(before.Interface(), fieldValue(&settings, s.field).Interface()) {
			names = append(names, s.name)
		}
	}
	return names
}

// compiles runs the result through what staging runs, on the bytes that
// are written: the size limit, strict decoding, then the compiler, all with
// the resolved limits.
func compiles(result policy.Policy, limits policy.Limits) error {
	document, err := indent(result)
	if err != nil {
		return err
	}
	if len(document) > limits.PolicyBytes {
		err = policy.Invalid(policy.CodeTooLarge, "policy_bytes")
	} else {
		var decoded policy.Policy
		if decoded, err = policy.DecodePolicy(document, limits); err == nil {
			_, err = compile.Compile(decoded, 0, time.Time{}, limits)
		}
	}
	if err != nil {
		return fmt.Errorf("the result is not a valid policy: %w", checkedLimits(err, limits))
	}
	return nil
}

// checkedLimits adds to a capacity refusal the resolved limits the policy
// was checked against; --config checks against a deployment's own.
func checkedLimits(err error, limits policy.Limits) error {
	invalid, ok := errors.AsType[*policy.PolicyError](err)
	if !ok || invalid.Code != policy.CodeLimitExceeded && invalid.Code != policy.CodeTooLarge {
		return err
	}
	return fmt.Errorf("%w (checked against %d APIs, %d operations, %d roles, %d permits and %d policy bytes; --config checks against a deployment's limits)",
		err, limits.APIs, limits.Operations, limits.Roles, limits.Permits, limits.PolicyBytes)
}

// settingNames names the API settings a description's root members state.
func settingNames(settings policy.API) []string {
	names := []string{}
	for _, s := range apiFields() {
		if !fieldValue(&settings, s.field).IsNil() {
			names = append(names, s.name)
		}
	}
	return names
}

// descriptionVersion is info.version as written: a string, or a plain number
// the YAML or JSON reader kept as a number.
func descriptionVersion(value any) string {
	switch version := value.(type) {
	case string:
		return version
	case json.Number:
		return version.String()
	}
	return ""
}
