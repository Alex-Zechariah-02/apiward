// Every stored transition kind is classified, and unpublished transitions are
// found by that classification.

package store_test

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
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

// Each kind's audit event, who names its transitions and whether it decides
// the served policy, as the contracts and the stored log records have them.
func TestKindMeanings(t *testing.T) {
	t.Parallel()
	type meaning struct {
		event          string
		server, policy bool
	}
	want := map[string]meaning{
		"genesis":              {"", true, true},
		"recovery_base":        {"", true, true},
		"publish":              {"", false, true},
		"cpa.activate":         {"cpa.activated", false, true},
		"cpa.confirm":          {"cpa.confirmed", false, true},
		"cpa.rollback":         {"cpa.rolled_back", false, true},
		"cpa.timeout":          {"cpa.timed_out", true, true},
		"tpo.create":           {"tpo.created", false, true},
		"tpo.revoke":           {"tpo.revoked", false, true},
		"tpo.expire":           {"tpo.expired", true, true},
		"candidate.create":     {},
		"candidate.withdraw":   {},
		"admin.enrol":          {"", true, false},
		"admin.password":       {},
		"account.block":        {"account.block", false, false},
		"account.unblock":      {"account.unblock", false, false},
		"address.block":        {"address.block", false, false},
		"address.unblock":      {"address.unblock", false, false},
		"keys.reload":          {"keys.reload", false, false},
		"operator.clock_reset": {"operator.clock_reset", false, false},
		"operator.install":     {},
		"operator.migrate":     {},
		"operator.restore":     {},
		"operator.disable":     {},
		"operator.enrol":       {},
	}
	policy := store.PolicyKinds()
	for _, kind := range storedKinds(t) {
		expected, named := want[kind]
		if !named {
			t.Errorf("%s: not named here", kind)
		}
		got := meaning{store.KindEvent(kind), store.ServerKind(kind), slices.Contains(policy, kind)}
		if got != expected {
			t.Errorf("%s: %+v, want %+v", kind, got, expected)
		}
	}
}

// Only the four kinds that end a provisional base name a disposition, and
// committing another kind as a resolution fails without a change.
func TestKindDispositions(t *testing.T) {
	t.Parallel()
	ends := map[string]string{
		"cpa.confirm":          "confirmed",
		"cpa.rollback":         "rolled_back",
		"cpa.timeout":          "timed_out",
		"operator.clock_reset": "timed_out",
	}
	for _, kind := range storedKinds(t) {
		if got := store.Disposition(kind); got != ends[kind] {
			t.Errorf("%s: disposition %q, want %q", kind, got, ends[kind])
		}
	}
	path := filepath.Join(t.TempDir(), "gateway.db")
	trial := storetest.Policy(false)
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{Provisional: &trial, Deadline: time.Now().Add(time.Hour)})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	wrong := store.TransitionRecord{ID: "wrong", Kind: store.KindPublish, Actor: "test", Target: "t", Digest: "d"}
	if err := st.CommitResolution(t.Context(), wrong, store.Authority{Confirmed: 1, Provisional: 2}, time.Now()); err == nil {
		t.Error("a publish ended a provisional base")
	}
	if _, found, err := st.Transition(t.Context(), wrong.ID); err != nil || found {
		t.Errorf("refused resolution stored: %v, %v", found, err)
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
