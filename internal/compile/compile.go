// Compiling a policy document into an immutable generation.

package compile

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// compilerVersion is part of every generation identity so that a change in
// compilation rules is visible even when the policy revision is unchanged.
const compilerVersion = "6"

// Generation is an immutable compiled effective policy. Requests capture one
// generation and never observe another.
type Generation struct {
	id        string
	revision  int64
	profile   string
	overrides []int64
	notAfter  time.Time

	exact     map[string]*target
	longest   int         // the longest exact target: longer paths skip the map
	prefixes  []*target   // ordered most specific first
	endpoints []*Endpoint // the upstreams, in policy order
	roles     map[string]bool
	document  []byte // the compiled policy's encoding, the digest input of ID
}

type target struct {
	pattern string
	prefix  string // "/a/" for "/a/*", "/" for "/*"; empty for exact targets
	methods map[string]*Rule
	// variants holds per method the conditioned rules, most conditions
	// first; a method's unconditioned rule, if any, is in methods.
	variants map[string][]*Rule
	allow    string // value for the Allow header
	// cors is the first operation (by method) on the target of an API with
	// browser access; nil when there is none.
	cors *Rule
}

type Rule struct {
	operation   string
	counter     string // the operation whose rate counter it uses
	index       int    // position in the policy's operations
	api         string
	upstream    string
	endpoint    *Endpoint
	forward     *rewrite // nil: the inbound path is forwarded unchanged
	settings    *apiRule
	permitted   bool
	public      bool                               // auth "none": no token is read
	roles       map[string]bool                    // roles holding a permit for this operation
	body        *BodyRule                          // nil: the operation accepts no body
	headers     *headerRule                        // nil: no header schema
	rate        *RateRule                          // nil: no rate limit
	rateKey     string                             // subject or direct peer address, checked by the compiler
	rateWindows []int64                            // distinct windows (ms) sharing this rule's counter
	when        *condition                         // nil: selected when no conditioned rule holds
	checks      [module.Validate + 1][]ModuleCheck // module checks by phase
}

// Compile validates a complete policy with the default module registry and
// builds its generation.
func Compile(p policy.Policy, revision int64, notAfter time.Time, limits policy.Limits) (*Generation, error) {
	return CompileWith(p, revision, notAfter, limits, nil)
}

// CompileWith validates a complete policy and builds its generation. It either
// returns a complete generation or an error; it never returns a partial one.
// It has no side effects. A non-zero deadline is the earliest persisted
// deadline the generation depends on. The policy must fit limits (zero
// members: the defaults). A nil modules argument selects module.Default().
func CompileWith(p policy.Policy, revision int64, deadline time.Time, limits policy.Limits, modules *module.Registry) (*Generation, error) {
	if !policy.SupportedSchema(p.SchemaVersion) {
		return nil, policy.Invalid(policy.CodeSchemaVersion, "schema_version")
	}
	if p.Profile == "" {
		return nil, policy.Invalid(policy.CodeInvalidValue, "profile")
	}
	if p.Profile != policy.ProfileCore {
		return nil, policy.Invalid(policy.CodeUnsupported, "profile")
	}
	if err := checkCounts(p, limits); err != nil {
		return nil, err
	}

	endpoints, err := compileUpstreams(p)
	if err != nil {
		return nil, err
	}

	apis, ordered, err := compileAPIs(p, endpoints)
	if err != nil {
		return nil, err
	}

	g := &Generation{revision: revision, profile: p.Profile, exact: map[string]*target{}}
	for _, u := range p.Upstreams {
		g.endpoints = append(g.endpoints, endpoints[u.ID])
	}
	if !deadline.IsZero() {
		g.notAfter = deadline.Round(0).Truncate(time.Millisecond)
	}
	targets, rules, operations, err := compileOperations(p, apis, endpoints, modules)
	if err != nil {
		return nil, err
	}
	if err := checkAPIs(p, ordered, operations); err != nil {
		return nil, err
	}
	if g.roles, err = checkPermits(p, rules); err != nil {
		return nil, err
	}
	if err := checkVariants(targets, p.Operations); err != nil {
		return nil, err
	}
	g.place(targets)
	if g.document, err = json.Marshal(p); err != nil {
		return nil, policy.Invalid(policy.CodeSchemaInvalid, "")
	}
	g.id = g.identify()
	return g, nil
}

// compileOperations compiles each operation into its rule, keyed by
// operation ID and in policy order, and groups the rules by target: a conditioned rule among its
// method's variants, an unconditioned one as the method's rule.
func compileOperations(p policy.Policy, apis map[string]*apiRule, endpoints map[string]*Endpoint, modules *module.Registry) (map[string]*target, map[string]*Rule, []*Rule, error) {
	targets := map[string]*target{}
	rules := map[string]*Rule{}
	ordered := make([]*Rule, 0, len(p.Operations))
	schemas := schemaSet{}
	extensions := modules.Extensions()
	for i, op := range p.Operations {
		if err := policy.CheckID(op.ID, "operations[%d].id", i); err != nil {
			return nil, nil, nil, err
		}
		if _, exists := rules[op.ID]; exists {
			return nil, nil, nil, policy.Invalid(policy.CodeDuplicateID, "operations[%d].id", i)
		}
		api, prefix, err := checkOperation(op, i, apis)
		if err != nil {
			return nil, nil, nil, err
		}
		t := targets[op.Target]
		if t == nil {
			t = &target{pattern: op.Target, prefix: prefix, methods: map[string]*Rule{}, variants: map[string][]*Rule{}}
			targets[op.Target] = t
		}
		if _, exists := t.methods[op.Method]; exists && op.When == nil {
			return nil, nil, nil, policy.Invalid("DUPLICATE_OPERATION", "operations[%d]", i)
		}
		r := &Rule{
			operation: op.ID,
			index:     i,
			api:       op.API,
			counter:   op.ID,
			upstream:  api.upstream,
			endpoint:  endpoints[api.upstream],
			forward:   api.forward,
			settings:  api,
			permitted: op.Access == policy.AccessAllow,
			public:    op.Auth == policy.AuthNone,
			roles:     map[string]bool{},
		}
		if err := compileControls(op, i, r, schemas); err != nil {
			return nil, nil, nil, err
		}
		if err := compileModules(op, i, r, extensions); err != nil {
			return nil, nil, nil, err
		}
		if op.When == nil {
			t.methods[op.Method] = r
		} else {
			t.variants[op.Method] = append(t.variants[op.Method], r)
		}
		rules[op.ID] = r
		ordered = append(ordered, r)
	}
	return targets, rules, ordered, nil
}

// checkOperation checks an operation's API reference, method, target,
// access and auth, and returns its API and its target's prefix (empty for
// an exact target).
func checkOperation(op policy.Operation, i int, apis map[string]*apiRule) (*apiRule, string, error) {
	api, ok := apis[op.API]
	if !ok {
		return nil, "", policy.Invalid(policy.CodeUnknownReference, "operations[%d].api", i)
	}
	if !policy.IsMethod(op.Method) {
		return nil, "", policy.Invalid("INVALID_METHOD", "operations[%d].method", i)
	}
	prefix, ok := parseTarget(op.Target)
	if !ok {
		return nil, "", policy.Invalid("INVALID_TARGET", "operations[%d].target", i)
	}
	if !api.forward.under(op.Target) {
		return nil, "", policy.Invalid(policy.CodeRewriteInvalid, "operations[%d].target", i)
	}
	if op.Access != policy.AccessAllow && op.Access != policy.AccessDeny {
		return nil, "", policy.Invalid(policy.CodeInvalidValue, "operations[%d].access", i)
	}
	if op.Auth != policy.AuthRequired && op.Auth != policy.AuthNone {
		return nil, "", policy.Invalid(policy.CodeInvalidValue, "operations[%d].auth", i)
	}
	return api, prefix, nil
}

// place sets each target's Allow header and CORS rule and files it under
// the exact targets or the prefixes, most specific prefix first.
func (g *Generation) place(targets map[string]*target) {
	for _, t := range targets {
		methods := slices.Collect(maps.Keys(t.methods))
		for m := range t.variants {
			if t.methods[m] == nil {
				methods = append(methods, m)
			}
		}
		sort.Strings(methods)
		for _, m := range methods {
			if t.cors == nil {
				t.cors = firstCORS(append([]*Rule{t.methods[m]}, t.variants[m]...))
			}
		}
		t.allow = strings.Join(methods, ", ")
		if t.prefix == "" {
			g.exact[t.pattern] = t
			g.longest = max(g.longest, len(t.pattern))
		} else {
			g.prefixes = append(g.prefixes, t)
		}
	}
	// Two prefixes that both match a path differ in length, so ordering by
	// length alone selects the most specific one regardless of declaration
	// order.
	sort.Slice(g.prefixes, func(i, j int) bool { return len(g.prefixes[i].prefix) > len(g.prefixes[j].prefix) })
}

// compileControls compiles an operation's body schema, header schema and rate
// rule into its rule, sharing schemas compiled for the same policy. A rule
// that cannot be compiled rejects the whole policy.
func compileControls(op policy.Operation, i int, r *Rule, schemas schemaSet) error {
	var err error
	if op.When != nil {
		if r.when, err = compileWhen(op.When, i); err != nil {
			return err
		}
	}
	if op.Body != nil {
		if op.Body.MaxBytes <= 0 || op.Body.MaxBytes > policy.MaxBodyLimit {
			return policy.Invalid(policy.CodeInvalidValue, "operations[%d].body.max_bytes", i)
		}
		schema, _, err := schemas.compile(op.Body.Schema, SchemaBody, fmt.Sprintf("operations[%d].body.schema", i))
		if err != nil {
			return err
		}
		r.body = &BodyRule{maxBytes: op.Body.MaxBytes, schema: schema}
	}
	if op.Headers != nil {
		r.headers, err = compileHeaders(schemas, op.Headers, fmt.Sprintf("operations[%d].headers", i))
		if err != nil {
			return err
		}
	}
	if op.Rate != nil {
		if r.public && op.Rate.Key == RateKeySubject {
			return policy.Invalid(policy.CodeInvalidValue, "operations[%d].rate", i)
		}
		r.rate, err = CompileRate(*op.Rate, fmt.Sprintf("operations[%d].rate", i))
		if err != nil {
			return err
		}
		r.rateKey = op.Rate.Key
	}
	return nil
}
