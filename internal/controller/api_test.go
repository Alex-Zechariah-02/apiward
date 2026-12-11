// The controller's exported surface and configuration refusals: the operations
// it allows other packages, and Publish confined to tests and the fault-injection build.

package controller

import (
	"errors"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// exported returns every exported identifier of the package: changes, reads,
// lifecycle and settings. Each change goes through the lock and the durable
// transition path; nothing here publishes a generation or commits a
// transition on its own, except Publish (see TestPublishOnlyInTests).
func exported() []string {
	return []string{
		"AdminWriteTimeout", "AdmissionAuditFailed", "AdmissionExpired", "AdmissionReady", "AdmissionUnavailable", "BaseKind",
		"CandidateGeneration", "Change", "Config", "Config.Check", "Controller",
		"Controller.Activate", "Controller.AddressIndex", "Controller.Addresses", "Controller.Admission", "Controller.Audit",
		"Controller.BeginStop", "Controller.Block", "Controller.BlockAddress", "Controller.Blocked",
		"Controller.Capture", "Controller.ChangePassword", "Controller.Clock", "Controller.CreateOverride", "Controller.Current",
		"Controller.Enrol", "Controller.EstablishBase", "Controller.Expired", "Controller.Gauges", "Controller.Keys", "Controller.Network",
		"Controller.Observations", "Controller.Open", "Controller.Publish", "Controller.Reads",
		"Controller.ReloadKeys", "Controller.Resolve", "Controller.RevokeOverride", "Controller.Sessions",
		"Controller.Settings", "Controller.Signer", "Controller.StageCandidate", "Controller.Start", "Controller.State",
		"Controller.Stop", "Controller.StopWithin", "Controller.Unblock", "Controller.UnblockAddress",
		"Controller.ValidateOverride", "Controller.Verifier", "Controller.WithdrawCandidate",
		"DefaultAuditWait", "DefaultHistory", "DefaultIdle", "DefaultIgnoredReads", "DefaultLifetime", "ErrAdminListen", "ErrSessionWindow", "ErrAdminShutdown", "ErrAuditBytes", "ErrAuditFiles", "ErrRequiredSetting", "ErrStarted", "ErrStopped", "GenesisBase", "MaxAuditFiles",
		"MaxAuditWait", "MaxConfirmSeconds", "MaxHistory", "MaxSession", "MinAuditBytes", "MinAuditFiles", "MinAuditWait", "MinHistory", "MinSession", "Outcome", "OverrideRequest", "Prepare", "RecoveryBase", "ShutdownWait",
		"configCause.Error", "configCause.Unwrap",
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
		}, ErrAdminListen, `admin_listen "0.0.0.0:8080" must be a literal loopback address with a port`},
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
