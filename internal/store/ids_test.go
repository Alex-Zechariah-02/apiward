// Transition ID namespaces never overlap.

package store

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
)

// No ID of one namespace can be an ID of another: a retry would otherwise
// find the record of a different change. The namespaces are read from the
// source, so a new one is checked too.
func TestNamespacesNeverOverlap(t *testing.T) {
	t.Parallel()
	file, err := parser.ParseFile(token.NewFileSet(), "ids.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := map[string]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, value := range spec.Values {
			literal, ok := value.(*ast.BasicLit)
			if !ok {
				t.Fatalf("%s is not a string literal", spec.Names[i].Name)
			}
			text, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			prefixes[spec.Names[i].Name] = Namespace(text).ID("")
		}
		return true
	})
	if len(prefixes) == 0 {
		t.Fatal("no namespace found in ids.go")
	}
	for name, prefix := range prefixes {
		for other, longer := range prefixes {
			if name != other && strings.HasPrefix(longer, prefix) {
				t.Errorf("%s (%q) overlaps %s (%q)", name, prefix, other, longer)
			}
		}
	}
}
