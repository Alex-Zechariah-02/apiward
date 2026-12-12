// The module runner: fixed phase order, refusals, failures, panics and the
// record of each module's result, through the real handler and audit log.

package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// probe is a test module: its member names what its check does.
type probe struct {
	info module.Info
	log  *probeLog
}

type probeLog struct {
	mu  sync.Mutex
	ran []string
}

func (p probe) Info() module.Info { return p.info }

func (p probe) Compile(_ module.Operation, raw json.RawMessage) (module.Check, error) {
	var action string
	if p.info.Phase == module.Ingress {
		action = "pass"
	} else if raw == nil {
		return nil, nil
	} else if err := json.Unmarshal(raw, &action); err != nil {
		return nil, err
	}
	if action == "compile_panic" {
		panic("compile")
	}
	return probeCheck{id: p.info.ID, action: action, log: p.log}, nil
}

type probeCheck struct {
	id, action string
	log        *probeLog
}

func (c probeCheck) Check(ctx context.Context, _ *module.Request) module.Result {
	c.log.mu.Lock()
	c.log.ran = append(c.log.ran, c.id)
	c.log.mu.Unlock()
	switch c.action {
	case "refuse":
		return module.Refuse(http.StatusForbidden, "probe_refused")
	case "fail":
		return module.Fail("probe failed")
	case "panic":
		panic("check")
	case "zero":
		return module.Result{}
	case "slow":
		<-ctx.Done()
	}
	return module.Pass()
}

// probeRegistry returns two probe modules per phase and their shared record.
func probeRegistry(t *testing.T) (*module.Registry, *probeLog) {
	t.Helper()
	log := &probeLog{}
	var probes []module.Control
	for _, p := range []module.Phase{module.Ingress, module.Identity, module.Authorise, module.Traffic, module.Validate} {
		for _, suffix := range []string{"b", "a"} {
			probes = append(probes, probe{info: module.Info{ID: p.String() + "_" + suffix, Phase: p, Version: "1.0.0"}, log: log})
		}
	}
	reg, err := module.NewRegistry(probes...)
	if err != nil {
		t.Fatal(err)
	}
	return reg, log
}

type fixedAuthority struct{ g *compile.Generation }

func (f fixedAuthority) Current() *compile.Generation    { return f.g }
func (fixedAuthority) Clock() *compile.Clock             { return compile.NewClock() }
func (fixedAuthority) Expired(*compile.Generation)       {}
func (fixedAuthority) Keys() KeySnapshot                 { return KeySnapshot{} }
func (fixedAuthority) Blocked() *store.BlockedAccounts   { return &store.BlockedAccounts{} }
func (fixedAuthority) AddressIndex() *store.AddressIndex { return nil }

// serve compiles a policy whose public endpoint GET /a/x has the given module
// members, sends one request under limits and returns the answer, whether it
// was forwarded, the request's final record, and the modules that ran.
func serve(t *testing.T, members map[string]string, limits Limits) (int, bool, map[string]any, []string) {
	t.Helper()
	reg, log := probeRegistry(t)
	op := policy.Operation{ID: "x", API: "a", Method: "GET", Target: "/a/x", Access: "allow", Auth: "none", Modules: map[string]json.RawMessage{}}
	for id, action := range members {
		encoded, err := json.Marshal(action)
		if err != nil {
			t.Fatal(err)
		}
		op.Modules[id] = encoded
	}
	g, err := compile.CompileWith(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Operations: []policy.Operation{op}, Roles: []policy.Role{{ID: "READER"}},
	}, 1, time.Time{}, policy.Limits{}, reg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log")
	auditLog := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 4})
	forwarded := false
	h, err := New(Deps{Authority: fixedAuthority{g}, Audit: auditLog, Observations: monitor.New(policy.DefaultWindow, policy.DefaultAPIs), Limiter: NewLimiter(policy.DefaultRateCounters), Clock: NewClock(), AuditTimeout: time.Second, Limits: limits, Modules: reg,
		Forward: func(w http.ResponseWriter, _ *http.Request) error {
			forwarded = true
			w.WriteHeader(http.StatusOK)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/a/x", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	h.ServeHTTP(rec, req)
	if err := auditLog.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var last map[string]any
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		var e map[string]any
		if err := json.Unmarshal(lines.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		if e["request_id"] != nil {
			last = e
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return rec.Code, forwarded, last, log.ran
}

// Modules run after the built-in stage of their phase, phase by phase and by
// ID within a phase; every one is recorded, and an unconfigured one reads NA.
func TestModuleOrder(t *testing.T) {
	code, forwarded, record, ran := serve(t, map[string]string{"identity_a": "pass", "identity_b": "pass", "authorise_b": "pass", "traffic_a": "pass", "validate_a": "pass", "validate_b": "pass"}, Limits{})
	want := []string{"ingress_a", "ingress_b", "identity_a", "identity_b", "authorise_b", "traffic_a", "validate_a", "validate_b"}
	if code != http.StatusOK || !forwarded || !slices.Equal(ran, want) {
		t.Fatalf("answer %d, forwarded %v, ran %v, want %v", code, forwarded, ran, want)
	}
	modules, ok := record["modules"].(map[string]any)
	if !ok {
		t.Fatalf("modules type %T, want map[string]any", record["modules"])
	}
	if record["schema"] != float64(audit.EventSchema) || modules["authorise_a"] != "NA" || modules["traffic_b"] != "NA" || modules["identity_b"] != "PASS" || modules["ingress_a"] != "PASS" || len(modules) != 10 {
		t.Fatalf("record: %v", record)
	}
}

// A refusal answers with the module's status and code at its phase's stage;
// a failure, a panic or a zero result answers 503 and records FAIL with the
// module's ID; nothing is forwarded and later modules read NE.
func TestModuleFailures(t *testing.T) {
	for _, tc := range []struct {
		action, stage, result, errorText string
		status                           int
	}{
		{"refuse", "RBAC", "REJECT", "probe_refused", http.StatusForbidden},
		{"fail", "RBAC", "FAIL", "module authorise_a: probe failed", http.StatusServiceUnavailable},
		{"panic", "RBAC", "FAIL", "module authorise_a: panic", http.StatusServiceUnavailable},
		{"zero", "RBAC", "FAIL", "module authorise_a: no result", http.StatusServiceUnavailable},
	} {
		code, forwarded, record, _ := serve(t, map[string]string{"authorise_a": tc.action, "authorise_b": "pass", "traffic_a": "pass"}, Limits{})
		stages, ok := record["stages"].(map[string]any)
		if !ok {
			t.Fatalf("stages type %T, want map[string]any", record["stages"])
		}
		if modules, ok := record["modules"].(map[string]any); !ok {
			t.Fatalf("modules type %T, want map[string]any", record["modules"])
		} else if code != tc.status || forwarded || record["stage"] != tc.stage || stages[tc.stage] != tc.result || record["error"] != tc.errorText ||
			modules["authorise_a"] != tc.result || modules["authorise_b"] != "NE" || modules["traffic_a"] != "NE" {
			t.Errorf("%s: answer %d, forwarded %v, record %v", tc.action, code, forwarded, record)
		}
	}
	reg, _ := probeRegistry(t)
	_, err := compile.CompileWith(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}}, APIs: []policy.API{{ID: "a", Upstream: "A"}},
		Operations: []policy.Operation{{ID: "x", API: "a", Method: "GET", Target: "/a/x", Access: "allow", Auth: "none", Modules: map[string]json.RawMessage{"validate_a": json.RawMessage(`"compile_panic"`)}}},
		Roles:      []policy.Role{{ID: "READER"}},
	}, 1, time.Time{}, policy.Limits{}, reg)
	if code := problemCode(err); code != "MODULE_FAILED operations[0].validate_a" {
		t.Errorf("panic in Compile: %v", err)
	}
}

// A module still checking when its phase's deadline passes refuses the
// request as a failed check does, while the client is still waiting.
func TestModulePastDeadline(t *testing.T) {
	code, forwarded, record, _ := serve(t, map[string]string{"traffic_a": "slow"}, Limits{ModuleTimeout: 50 * time.Millisecond})
	if modules, ok := record["modules"].(map[string]any); !ok {
		t.Fatalf("modules type %T, want map[string]any", record["modules"])
	} else if code != http.StatusServiceUnavailable || forwarded || modules["traffic_a"] != "FAIL" || record["error"] != "module traffic_a: the phase ran out of time" {
		t.Fatalf("answer %d, forwarded %v, record %v", code, forwarded, record)
	}
}

// A member for a module this build has is read as its settings; any other
// unknown member, and a member for an Ingress module, is refused.
func TestModuleUnknownMember(t *testing.T) {
	reg, _ := probeRegistry(t)
	document := func(member string) []byte {
		return []byte(`{"schema_version":4,"profile":"core","upstreams":[{"id":"A","dial":"127.0.0.1:9"}],"apis":[{"id":"a","upstream":"A"}],` +
			`"operations":[{"id":"x","api":"a","method":"GET","target":"/a/x","access":"allow","auth":"none",` + member + `}],"roles":[{"id":"READER"}],"permits":[]}`)
	}
	p, err := policy.DecodePolicyWith(document(`"identity_a":"pass"`), policy.Limits{}, reg)
	if err != nil || string(p.Operations[0].Modules["identity_a"]) != `"pass"` {
		t.Fatalf("registered member: %v %v", p.Operations, err)
	}
	if _, err := policy.DecodePolicyWith(document(`"missing_module":"pass"`), policy.Limits{}, reg); problemCode(err) != "UNKNOWN_FIELD missing_module" {
		t.Errorf("unknown member: %v", err)
	}
	p, err = policy.DecodePolicyWith(document(`"ingress_a":"pass"`), policy.Limits{}, reg)
	if err == nil {
		_, err = compile.CompileWith(p, 1, time.Time{}, policy.Limits{}, reg)
	}
	if problemCode(err) != "UNKNOWN_FIELD operations[0].ingress_a" {
		t.Errorf("ingress member: %v", err)
	}
}

// A module value has one byte form whatever its member order, and a value
// past the JSON bounds is refused at decoding rather than at encoding.
func TestModuleValueCanonical(t *testing.T) {
	reg, _ := probeRegistry(t)
	document := func(value string) []byte {
		return []byte(`{"schema_version":4,"profile":"core","upstreams":[{"id":"A","dial":"127.0.0.1:9"}],"apis":[{"id":"a","upstream":"A"}],` +
			`"operations":[{"id":"x","api":"a","method":"GET","target":"/a/x","access":"allow","auth":"none","identity_a":` + value + `}],"roles":[{"id":"READER"}],"permits":[]}`)
	}
	var encoded []string
	for _, value := range []string{`{"b":{"d":1,"c":2},"a":[2,1]}`, `{"a":[2,1],"b":{"c":2,"d":1}}`} {
		p, err := policy.DecodePolicyWith(document(value), policy.Limits{}, reg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := policy.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, string(out))
	}
	if encoded[0] != encoded[1] || !strings.Contains(encoded[0], `"identity_a": {
        "a": [
          2,
          1
        ],`) {
		t.Fatalf("module values not canonical:\n%s\n%s", encoded[0], encoded[1])
	}
	many := "[" + strings.TrimSuffix(strings.Repeat("1,", policy.MaxJSONValues), ",") + "]"
	if _, err := policy.DecodePolicyWith(document(many), policy.Limits{}, reg); problemCode(err) != "SCHEMA_INVALID operations[0].identity_a" {
		t.Errorf("value past the value bound: %v", err)
	}
}

func problemCode(err error) string {
	var problem *policy.PolicyError
	if !errors.As(err, &problem) {
		return ""
	}
	return problem.Code + " " + problem.Field
}
