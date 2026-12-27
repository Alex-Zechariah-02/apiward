// The controller's exported surface, configuration refusals and module
// threading: the operations it allows other packages, and Publish confined
// to tests and the fault-injection build.

package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// exported returns every exported identifier of the package: changes, reads,
// lifecycle and settings. Each change goes through the lock and the durable
// transition path; nothing here publishes a generation or commits a
// transition on its own, except Publish (see TestPublishOnlyInTests).
func exported() []string {
	return []string{
		"AdminWriteTimeout", "AdmissionAuditFailed", "AdmissionExpired", "AdmissionReady", "AdmissionUnavailable", "Admissions", "BaseKind", "StateReconcile", "StoredPolicy", "UnstoredReasons",
		"CandidateGenerationWith", "Change", "Config", "Config.Check", "Controller",
		"Controller.Activate", "Controller.AddressIndex", "Controller.Addresses", "Controller.Admission", "Controller.Audit",
		"Controller.BeginStop", "Controller.Block", "Controller.BlockAddress", "Controller.Blocked",
		"Controller.Capture", "Controller.ChangePassword", "Controller.Changes", "Controller.Clock", "Controller.CreateOverride", "Controller.Current",
		"Controller.Enrol", "Controller.EstablishBase", "Controller.Expired", "Controller.Gauges", "Controller.Keys", "Controller.Network",
		"Controller.Observations", "Controller.Observe", "Controller.Open", "Controller.Publish", "Controller.Reads",
		"Controller.ReloadKeys", "Controller.Resolve", "Controller.RevokeOverride", "Controller.Sessions",
		"Controller.Settings", "Controller.Signer", "Controller.StageCandidate", "Controller.Start", "Controller.State",
		"Controller.Stop", "Controller.StopWithin", "Controller.Stopping", "Controller.Unblock", "Controller.UnblockAddress", "Controller.Unfinished",
		"Controller.ValidateOverride", "Controller.Verifier", "Controller.WithdrawCandidate",
		"DefaultAuditWait", "DrainMessage", "DefaultHistory", "DefaultIdle", "DefaultIgnoredReads", "DefaultLifetime", "ErrAdminListen", "ErrSessionWindow", "ErrAdminShutdown", "ErrAuditBytes", "ErrAuditFiles", "ErrRequiredSetting", "ErrStarted", "ErrStopped", "GenesisBase", "MaxAuditFiles",
		"MaxAuditWait", "MaxConfirmSeconds", "MaxHistory", "MaxSession", "MinAuditBytes", "MinAuditFiles", "MinAuditWait", "MinHistory", "MinSession", "Observation", "Outcome", "OverrideRequest", "Prepare", "RecoveryBase", "Reload", "ShutdownWait",
		"configCause.Error", "configCause.Unwrap", "openStep.Error",
	}
}

// A new exported name is a new way into the authority, so it is listed here
// on purpose or not at all.
func TestControllerAPI(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			got = append(got, exportedNames(t, decl)...)
		}
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(exported())); !slices.Equal(got, want) {
		t.Fatalf("exported identifiers\n got %v\nwant %v", got, want)
	}
}

type passingModule struct{}

func (passingModule) Info() module.Info {
	return module.Info{ID: "passing", Phase: module.Validate}
}

func (passingModule) Compile(module.Operation, json.RawMessage) (module.Check, error) {
	return nil, nil
}

// Settlement and override compilation use the configured module set, so a
// committed base with module settings still compiles.
func TestConfiguredModulesCompile(t *testing.T) {
	registry, err := module.NewRegistry(passingModule{})
	if err != nil {
		t.Fatal(err)
	}
	base := storetest.Protected()
	base.Operations[0].Modules = map[string]json.RawMessage{"passing": mustJSON("on")}
	e := newEnv(t)
	storetest.Seed(t, e.database, base, storetest.Options{Administrator: "admin"})
	cfg := e.controllerConfig()
	cfg.Modules = registry
	c := e.own(cfg)
	if _, err := CandidateGenerationWith(c.Network(), base, 1, nil, c.config.Limits, registry); err != nil {
		t.Fatalf("candidate compile: %v", err)
	}

	a, err := c.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.compileDue(t.Context(), a, due{}); err != nil {
		t.Fatalf("settlement compile: %v", err)
	}

	expected := sql.NullInt64{Int64: 1, Valid: true}
	request := permitOverride(store.OverrideException, "READER", "write-a", 60)
	creation := store.TransitionRecord{ID: "module-create", Kind: store.KindCreate, Actor: "admin", Target: "permit:READER:write-a", Expected: expected, Digest: "module-create"}
	created, status := c.CreateOverride(t.Context(), creation, request)
	if status != http.StatusOK {
		t.Fatalf("create override: %d %+v", status, created)
	}
	secondRequest := permitOverride(store.OverrideContainment, "READER", "read-b", 60)
	secondCreation := store.TransitionRecord{ID: "module-create-second", Kind: store.KindCreate, Actor: "admin", Target: "permit:READER:read-b", Expected: expected, Digest: "module-create-second"}
	second, status := c.CreateOverride(t.Context(), secondCreation, secondRequest)
	if status != http.StatusOK {
		t.Fatalf("create second override: %d %+v", status, second)
	}
	revocation := store.TransitionRecord{ID: "module-revoke", Kind: store.KindRevoke, Actor: "admin", Target: "override", Expected: expected, Digest: "module-revoke"}
	revoked, status := c.RevokeOverride(t.Context(), revocation, created.Override)
	if status != http.StatusOK {
		t.Fatalf("revoke override: %d %+v", status, revoked)
	}
}

// Invalid settings carry a typed cause through errors.Is without changing
// the text an operator reads.
func TestSettingsRefusalCauses(t *testing.T) {
	cases := []struct {
		name  string
		check func() error
		cause error
		text  string
	}{
		{"required setting", func() error { return Config{}.Check() }, ErrRequiredSetting, "database, audit_log and admin_listen are required"},
		{"admin listener", func() error {
			return Config{Database: "gateway.db", AuditLog: "audit.log", AdminListen: "0.0.0.0:8080"}.Check()
		}, ErrAdminListen, "admin_listen must be a literal loopback address with a port"},
		{"secret admin listener", func() error {
			return Config{Database: "gateway.db", AuditLog: "audit.log", AdminListen: "admin-secret-value"}.Check()
		}, ErrAdminListen, "admin_listen must be a literal loopback address with a port"},
		{"audit bytes", func() error {
			cfg := Config{AuditMaxBytes: MinAuditBytes - 1}
			return cfg.applyDefaults()
		}, ErrAuditBytes, "audit_max_bytes must be 4096 to 1073741824"},
		{"audit files", func() error {
			cfg := Config{AuditMaxFiles: 1}
			return cfg.applyDefaults()
		}, ErrAuditFiles, "audit_max_files must be 2 to 1000"},
		{"session window", func() error {
			cfg := Config{AdminIdleTimeout: 500 * time.Millisecond}
			return cfg.applyDefaults()
		}, ErrSessionWindow, "admin_idle_timeout and admin_session_lifetime must be 1s to 24h0m0s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.check()
			if !errors.Is(err, tc.cause) {
				t.Fatalf("%v does not match %v", err, tc.cause)
			}
			if err.Error() != tc.text {
				t.Fatalf("error text %q, want %q", err, tc.text)
			}
		})
	}
}

func exportedNames(t testing.TB, decl ast.Decl) []string {
	t.Helper()
	var names []string
	switch d := decl.(type) {
	case *ast.FuncDecl:
		name := d.Name.Name
		if d.Recv != nil {
			receiver := d.Recv.List[0].Type
			if star, ok := receiver.(*ast.StarExpr); ok {
				receiver = star.X
			}
			ident, ok := receiver.(*ast.Ident)
			if !ok {
				t.Fatalf("receiver type %T, want *ast.Ident", receiver)
			}
			name = ident.Name + "." + name
		}
		if ast.IsExported(d.Name.Name) {
			names = append(names, name)
		}
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				if s.Name.IsExported() {
					names = append(names, s.Name.Name)
				}
			case *ast.ValueSpec:
				for _, n := range s.Names {
					if n.IsExported() {
						names = append(names, n.Name)
					}
				}
			}
		}
	}
	return names
}

// Publish installs a whole policy without Confirmed Policy Activation, so no
// production source of the module may call it: only tests and files built
// with the faultinject tag.
func TestPublishOnlyInTests(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (entry.Name() == "node_modules" || strings.HasPrefix(entry.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		// A folder with its own go.mod is another module, not this one's source.
		if _, err := os.Stat(filepath.Join(path, "go.mod")); entry.IsDir() && path != root && err == nil {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil || !production(file) {
			return err
		}
		// Any reference counts, so a method value passed on and called later
		// is found as well as a direct call.
		ast.Inspect(file, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Publish" {
				t.Errorf("%s refers to Publish outside a test or faultinject build", path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// production reports whether file is built without the faultinject tag.
func production(file *ast.File) bool {
	for _, group := range file.Comments {
		if group.Pos() > file.Package {
			break
		}
		for _, line := range group.List {
			if expr, err := constraint.Parse(line.Text); err == nil {
				return expr.Eval(func(tag string) bool { return tag != "faultinject" })
			}
		}
	}
	return true
}
