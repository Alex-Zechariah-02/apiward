// Every stored transition kind is classified, and unpublished transitions are
// found by that classification.

package store_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// storedKinds parses the package's non-test source and returns the literal
// value of every top-level constant whose name starts with Kind.
// A Kind it cannot read fails rather than skipping it: a missed kind is unclassified.
func storedKinds(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			var values []ast.Expr
			for _, spec := range gen.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if len(v.Values) > 0 {
					values = v.Values
				}
				for i, ident := range v.Names {
					if !strings.HasPrefix(ident.Name, "Kind") {
						continue
					}
					if i >= len(values) {
						t.Errorf("%s: missing value; write it as one string literal", ident.Name)
						continue
					}
					lit, ok := values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("%s: write it as one string literal", ident.Name)
						continue
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					kinds = append(kinds, value)
				}
			}
		}
	}
	if len(kinds) == 0 {
		t.Fatal("no Kind constants found")
	}
	return kinds
}

// A Kind constant the classification does not name, or names with the wrong
// family, is a kind whose transitions would be handled by the wrong feature.
func TestKindsKnown(t *testing.T) {
	t.Parallel()
	for _, kind := range storedKinds(t) {
		family, known := store.KindFamily(kind)
		if !known {
			t.Errorf("%s: not classified", kind)
			continue
		}
		want := store.FamilyNone
		switch {
		case strings.HasPrefix(kind, "cpa."):
			want = store.FamilyActivation
		case strings.HasPrefix(kind, "tpo."):
			want = store.FamilyOverride
		}
		if family != want {
			t.Errorf("%s: family %v, want %v", kind, family, want)
		}
	}
}

// A committed, unpublished transition with no result revision is returned
// only when its kind changes the served policy: missing the kind table entry
// would lose it after a crash.
func TestUnpublishedKinds(t *testing.T) {
	t.Parallel()
	named := map[string]bool{
		"tpo.create":      true,
		"tpo.revoke":      true,
		"tpo.expire":      true,
		"account.block":   true,
		"account.unblock": true,
		"address.block":   true,
		"address.unblock": true,
		"keys.reload":     true,
	}
	st := open(t)
	ctx := context.Background()
	var want []string
	for _, kind := range storedKinds(t) {
		id := "test:unpublished:" + kind
		t0 := store.TransitionRecord{ID: id, Kind: kind, Actor: "test", Target: "t", Digest: "d"}
		if err := st.CommitControl(ctx, t0, []byte(`{}`), nil, time.Now()); err != nil {
			t.Fatal(err)
		}
		if named[kind] {
			want = append(want, id)
		}
	}
	got, err := st.Unpublished(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("unpublished %v, want %v", got, want)
	}
}
