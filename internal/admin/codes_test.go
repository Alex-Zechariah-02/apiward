// The error codes and refusal reasons the Admin API can send, read from the
// syntax tree of the packages that write them, for the Dashboard contract.

package admin

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// answers maps each function that writes an error answer to the place of its
// code argument.
func answers() map[string]int {
	return map[string]int{"adminError": 2, "refuse": 3, "refuseField": 3, "fail": 3}
}

// parsed returns the syntax trees of a sibling package's production files.
func parsed(t *testing.T, name string) []*ast.File {
	t.Helper()
	dir := filepath.Join("..", name)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}
	return files
}

// literal is the value of a string literal.
func literal(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	value, err := strconv.Unquote(lit.Value)
	return value, err == nil
}

// called is the name of the function a call names, without its receiver or
// package.
func called(call *ast.CallExpr) string {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

// errorCodes returns the sorted codes the package's handlers answer with. A
// code that is not written as a literal fails t, so none is missed.
func errorCodes(t *testing.T) []string {
	t.Helper()
	codes := map[string]bool{"bad_request": true} // invalidField writes it itself
	places := answers()
	for _, file := range parsed(t, "admin") {
		for _, decl := range file.Decls {
			f, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			// The answer functions pass their own code on to each other.
			if _, passes := places[f.Name.Name]; passes {
				continue
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				place, answer := places[called(call)]
				if !answer {
					return true
				}
				code, ok := literal(call.Args[place])
				if !ok {
					t.Errorf("%s: write the code of %s as a string literal", f.Name.Name, called(call))
					return true
				}
				codes[code] = true
				return true
			})
		}
	}
	return slices.Sorted(maps.Keys(codes))
}

// refusalReasons returns the sorted reasons a refused change can carry: every
// upper-case code the controller and the policy package write, and every code
// the compiler gives policy.Invalid itself.
func refusalReasons(t *testing.T) []string {
	t.Helper()
	reason := regexp.MustCompile("^[A-Z][A-Z_]{3,}$")
	reasons := map[string]bool{}
	keep := func(expr ast.Expr) bool {
		value, ok := literal(expr)
		if ok && reason.MatchString(value) {
			reasons[value] = true
		}
		return ok
	}
	for _, file := range parsed(t, "controller") {
		ast.Inspect(file, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok {
				keep(lit)
			}
			return true
		})
	}
	for _, file := range parsed(t, "policy") {
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, name := range spec.Names {
				if strings.HasPrefix(name.Name, "Code") && i < len(spec.Values) {
					keep(spec.Values[i])
				}
			}
			return true
		})
	}
	for _, name := range []string{"policy", "compile"} {
		for _, file := range parsed(t, name) {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || called(call) != "Invalid" || keep(call.Args[0]) {
					return true
				}
				code := call.Args[0]
				if selected, ok := code.(*ast.SelectorExpr); ok {
					code = selected.Sel
				}
				if ident, ok := code.(*ast.Ident); !ok || !strings.HasPrefix(ident.Name, "Code") {
					t.Errorf("%s: give policy.Invalid a string literal or a policy Code constant", name)
				}
				return true
			})
		}
	}
	return slices.Sorted(maps.Keys(reasons))
}
