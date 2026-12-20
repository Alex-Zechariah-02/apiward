// Generation identity: a relabelled generation keeps its own overrides.

package compile

import (
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A caller that reuses its overrides slice after Relabel must not change the
// relabelled generation, whose ID was computed from the slice's contents.
func TestRelabelKeepsItsOverrides(t *testing.T) {
	t.Parallel()
	g, err := Compile(benchPolicy(1), 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	overrides := []int64{4, 5}
	labelled := g.Relabel(2, overrides)
	id := labelled.ID()
	overrides[0] = 9
	if got := labelled.Overrides(); !slices.Equal(got, []int64{4, 5}) {
		t.Fatalf("overrides %v after the caller's write, want [4 5]", got)
	}
	if again := labelled.Relabel(2, labelled.Overrides()); again.ID() != id {
		t.Fatalf("ID %s no longer matches the overrides (%s)", id, again.ID())
	}
	labelled.Overrides()[1] = 9
	if got := labelled.Overrides(); !slices.Equal(got, []int64{4, 5}) {
		t.Fatalf("overrides %v after a write to the returned copy, want [4 5]", got)
	}
}

// A label identify writes parses back into the same revision and overrides;
// strings outside the label grammar are refused.
func TestParseGeneration(t *testing.T) {
	t.Parallel()
	g, err := Compile(benchPolicy(1), 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	valid := []struct {
		id        string
		revision  int64
		overrides []int64
	}{
		{g.ID(), 1, nil},
		{g.Relabel(2, []int64{4, 5}).ID(), 2, []int64{4, 5}},
	}
	for _, tc := range valid {
		revision, overrides, ok := ParseGeneration(tc.id)
		if !ok {
			t.Fatalf("ParseGeneration(%q) rejected a label from identify", tc.id)
		}
		if revision != tc.revision || !slices.Equal(overrides, tc.overrides) {
			t.Fatalf("ParseGeneration(%q) = (%d, %v), want (%d, %v)",
				tc.id, revision, overrides, tc.revision, tc.overrides)
		}
	}
	for _, id := range []string{"", "r1", "r0-abc", "r1+o-abc", "r1+o0-abc", "garbage"} {
		if _, _, ok := ParseGeneration(id); ok {
			t.Fatalf("ParseGeneration(%q) accepted an invalid label", id)
		}
	}
}
