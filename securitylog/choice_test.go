// A rule's pick names a place in the listing: what the rule does to its
// candidates never changes which file goes.

package securitylog_test

import (
	"context"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestTrimIgnoresChangedCandidates(t *testing.T) {
	t.Parallel()
	listing := []securitylog.File{archived("a.log.gz", 100), archived("b.log.gz", 100)}
	var evicted []string
	left, err := securitylog.Trim(context.Background(), listing, securitylog.Pass{
		Rules: []securitylog.Rule{{Reason: "archive_budget", Pick: func(c []securitylog.File, _ func(bool) int64) securitylog.Choice {
			if len(c) < 2 {
				return securitylog.Choice{}
			}
			c[0].Name, c[0].Dir = "state.db", "elsewhere"
			return securitylog.Take(0, 0)
		}}},
		Evict: func(e securitylog.Eviction) error {
			evicted = append(evicted, e.File.Path())
			return nil
		},
		Report: func(f securitylog.File, err error) { t.Errorf("reported %s: %v", f.Name, err) },
	})
	if err != nil || !slices.Equal(evicted, []string{listing[0].Path()}) || !slices.Equal(left, listing[1:]) {
		t.Fatalf("evicted %v, left %v, err %v", evicted, left, err)
	}
}
