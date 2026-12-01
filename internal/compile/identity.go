// Generation identity: the label naming the base revision and overrides,
// the digest of the compiled document and deadline, and their read-only
// accessors.

package compile

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ID names the generation: its label and digest (see identify).
func (g *Generation) ID() string { return g.id }

// Revision is the base policy revision the generation was compiled from.
func (g *Generation) Revision() int64 { return g.revision }

// Profile is the policy's deployment profile.
func (g *Generation) Profile() string { return g.profile }

// Overrides returns a copy of the temporary overrides applied to the base
// revision, in order.
func (g *Generation) Overrides() []int64 { return slices.Clone(g.overrides) }

// NotAfter, when not zero, is the earliest persisted deadline the generation
// depends on (a provisional base's confirmation deadline or an override's
// expiry), after which it must no longer admit requests even if the
// controller has not yet replaced it.
func (g *Generation) NotAfter() time.Time { return g.notAfter }

// Relabel returns a copy of g identified as the generation of revision
// with overrides, the temporary overrides applied to it in order.
// Compilation depends on neither, so only Revision, Overrides and ID
// differ, and g itself stays unchanged.
func (g *Generation) Relabel(revision int64, overrides []int64) *Generation {
	labelled := *g
	labelled.revision = revision
	labelled.overrides = slices.Clone(overrides)
	labelled.id = labelled.identify()
	return &labelled
}

// identify names g by its base revision, the overrides applied to it (as
// "+o<id>.<id>…") and a digest of the compiled document and deadline. A
// generation without overrides keeps the form "r<revision>-…".
func (g *Generation) identify() string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%s|%d|%d|", compilerVersion, g.revision, g.notAfter.UnixMilli())
	var label strings.Builder
	fmt.Fprintf(&label, "r%d", g.revision)
	for i, id := range g.overrides {
		separator := "."
		if i == 0 {
			separator = "+o"
		}
		fmt.Fprintf(&label, "%s%d", separator, id)
		fmt.Fprintf(sum, "o%d|", id)
	}
	sum.Write(g.document)
	// 48 bits tell apart the generations one deployment ever publishes; the
	// label already names the revision and overrides.
	return fmt.Sprintf("%s-%s", label.String(), hex.EncodeToString(sum.Sum(nil))[:12])
}
