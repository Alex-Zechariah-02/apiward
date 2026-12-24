// The fault build's outcome kinds are the ones the controller writes.

package controller

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// The fault package may import neither the store nor the audit log, so its
// writer holds a copy of the outcome kinds that a fault point stops.
func TestFaultKnowsEveryPublishedOutcome(t *testing.T) {
	t.Parallel()
	source, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "fault", "fault.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var known []string
	ast.Inspect(source, func(node ast.Node) bool {
		function, ok := node.(*ast.FuncDecl)
		if ok && function.Name.Name != "WriteAudit" {
			return false
		}
		list, ok := node.(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, element := range list.Elts {
			literal, ok := element.(*ast.BasicLit)
			if !ok {
				t.Fatalf("WriteAudit lists something other than a literal kind: %T", element)
			}
			kind, err := strconv.Unquote(literal.Value)
			if err != nil {
				t.Fatal(err)
			}
			known = append(known, kind)
		}
		return false
	})
	written := []string{outcomeKind(store.TransitionRecord{Kind: store.KindPublish, Revision: 1})}
	for _, kind := range store.Kinds() {
		// The clock is reset by an operator command, never by the running gateway.
		if kind == store.KindClockReset {
			continue
		}
		if event := outcomeKind(store.TransitionRecord{Kind: kind}); event != audit.TransitionCommitted {
			written = append(written, event)
		}
	}
	slices.Sort(known)
	slices.Sort(written)
	if !slices.Equal(known, written) {
		t.Errorf("fault.WriteAudit stops %q, the controller writes %q", known, written)
	}
}
