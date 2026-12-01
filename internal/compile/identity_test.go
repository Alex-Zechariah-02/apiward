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
