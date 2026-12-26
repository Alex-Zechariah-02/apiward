// Layering of the internal packages (none imports a package above it), the
// internal packages each public package may reach, and the boundary between
// the gateway and the Fetch example module.

package gateway

import (
	"errors"
	"go/build"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// layerTable lists, for each internal package, the internal packages it may import.
func layerTable() map[string][]string {
	return map[string][]string{
		"fault":       nil,
		"filecheck":   nil,
		"adminui":     nil,
		"policy":      nil,
		"compile":     {"fault", "policy"},
		"forward":     {"filecheck", "policy", "compile"},
		"store":       {"fault", "filecheck", "policy"},
		"audit":       {"fault", "filecheck"},
		"session":     nil,
		"connections": nil,
		"monitor":     {"policy", "compile", "audit"},
		"issuertest":  nil,
		"timetest":    nil,
		"audittest":   nil,
		"storetest":   {"policy", "store"},
		"pipeline":    {"fault", "filecheck", "policy", "compile", "forward", "store", "audit", "monitor"},
		"controller":  {"fault", "policy", "compile", "forward", "store", "audit", "session", "monitor", "pipeline", "connections"},
		"admin":       {"policy", "compile", "store", "audit", "session", "monitor", "pipeline", "controller"},
		"operator":    {"fault", "filecheck", "policy", "store", "audit", "session"},
		"gatewaytest": {"policy", "store", "storetest", "audit", "session", "pipeline", "controller", "issuertest", "demoports", "testfixture"},
		"testfixture": nil,
		"once":        nil,
		"demoports":   nil,
		"openapi":     {"filecheck", "policy", "compile", "once"},
		"gateway":     {"fault", "filecheck", "policy", "compile", "forward", "store", "audit", "session", "monitor", "pipeline", "controller", "admin", "operator", "adminui", "connections", "once", "openapi"},
		// integration tests reach the gateway only through its processes.
		"integration": {"fault", "policy", "compile", "store", "audit", "session", "monitor", "pipeline", "controller"},
	}
}

// exposedTable lists, for each package outside internal/, the internal packages its
// non-test code may import: a public package reaches the core only through
// these, never the store, audit writer or forwarder directly.
func exposedTable() map[string][]string {
	return map[string][]string{
		".":                           {"gateway"},
		"policy":                      {"policy", "compile"},
		"policy/policytest":           nil,
		"examples/embed":              nil,
		"module":                      nil,
		"securitylog":                 {"filecheck"},
		"securitylog/securitylogtest": nil,
	}
}

// supportPackages exist for tests: any package's tests may import them,
// production code never.
func supportPackages() []string {
	return []string{"issuertest", "storetest", "gatewaytest", "demoports", "testfixture", "timetest", "audittest"}
}

// Every support package has a row, and no row of production code allows one.
func TestSupportPackagesStayInTests(t *testing.T) {
	t.Parallel()
	table, support := layerTable(), supportPackages()
	for _, name := range support {
		if _, listed := table[name]; !listed {
			t.Errorf("support package %s has no row in the layer table", name)
		}
	}
	for name, allowed := range table {
		for _, dep := range allowed {
			if slices.Contains(support, dep) && !slices.Contains(support, name) {
				t.Errorf("the row of internal/%s allows the support package %s", name, dep)
			}
		}
	}
}

func TestPackageLayers(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	module := modulePath(t, root)
	var found []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() || path == filepath.Join(root, "internal") {
			return err
		}
		// The go tool ignores these directories, so they hold no package.
		if name := d.Name(); name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			return filepath.SkipDir
		}
		// A folder of data, such as a copied web build, holds no package.
		ok, err := hasGoFiles(path)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(filepath.Join(root, "internal"), path)
		if err != nil {
			return err
		}
		found = append(found, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	table := layerTable()
	for _, name := range found {
		allowed, listed := table[name]
		if !listed {
			t.Errorf("internal/%s is not in the layer table", name)
			continue
		}
		for _, tags := range [][]string{nil, {"faultinject"}} {
			ctx := build.Default
			ctx.BuildTags = tags
			pkg, err := ctx.ImportDir(filepath.Join(root, "internal", filepath.FromSlash(name)), 0)
			if err != nil {
				t.Fatalf("internal/%s: %v", name, err)
			}
			// The store keeps documents as bytes; reading one needs no module set.
			if name == "store" && slices.Contains(pkg.Imports, module+"/module") {
				t.Errorf("internal/store imports module (tags %v)", tags)
			}
			for _, imp := range pkg.Imports {
				dep, ok := strings.CutPrefix(imp, module+"/internal/")
				if ok && !slices.Contains(allowed, dep) {
					t.Errorf("internal/%s imports internal/%s (tags %v)", name, dep, tags)
				}
			}
			for _, imp := range slices.Concat(pkg.TestImports, pkg.XTestImports) {
				dep, ok := strings.CutPrefix(imp, module+"/internal/")
				// An external test package (package x_test) imports the package it tests.
				if ok && dep != name && !slices.Contains(allowed, dep) && !slices.Contains(supportPackages(), dep) {
					t.Errorf("internal/%s tests import internal/%s (tags %v)", name, dep, tags)
				}
			}
		}
	}
}

func TestPublicImports(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	module := modulePath(t, root)
	for name, allowed := range exposedTable() {
		pkg, err := build.Default.ImportDir(filepath.Join(root, filepath.FromSlash(name)), 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range pkg.Imports {
			dep, ok := strings.CutPrefix(imp, module+"/internal/")
			if ok && !slices.Contains(allowed, dep) {
				t.Errorf("%s imports internal/%s", name, dep)
			}
		}
	}
}

// TestNoExampleImports keeps the gateway apart from its examples: no gateway
// package imports the Fetch application or a package under examples/. (Go's
// internal rule already keeps Fetch out of the gateway's internal packages.)
func TestNoExampleImports(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	module := modulePath(t, root)
	banned := []string{module + "/examples/", "github.com/Alex-Zechariah-02/fetch"}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		switch name := d.Name(); {
		case name == "node_modules", name == "testdata", name == "dashboard", path != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")):
			return filepath.SkipDir
		}
		// A folder with its own go.mod is another module, not gateway code.
		if _, err := os.Stat(filepath.Join(path, "go.mod")); path != root && err == nil {
			return filepath.SkipDir
		}
		for _, tags := range [][]string{nil, {"faultinject"}} {
			ctx := build.Default
			ctx.BuildTags = tags
			pkg, err := ctx.ImportDir(path, 0)
			if _, ok := errors.AsType[*build.NoGoError](err); ok {
				return nil
			}
			if err != nil {
				return err
			}
			for _, imp := range slices.Concat(pkg.Imports, pkg.TestImports, pkg.XTestImports) {
				if slices.ContainsFunc(banned, func(prefix string) bool { return strings.HasPrefix(imp, prefix) }) {
					t.Errorf("%s imports an example: %s", filepath.ToSlash(path), imp)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func hasGoFiles(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() && strings.HasSuffix(e.Name(), ".go") }), nil
}

func modulePath(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			return strings.TrimSpace(rest)
		}
	}
	t.Fatal("go.mod has no module line")
	return ""
}
