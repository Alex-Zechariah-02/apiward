// A security log search without an active file, and one whose client left.

package monitor

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

// A log without an active file, as while its disk is full, still answers from
// the rotated files and names the active one as missing.
func TestSearchLogAnswersWithoutActiveFile(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active+".1", 1, 2, "")
	result, err := searchPaths(t.Context(), []string{active, active + ".1"}, nil, Query{}, 100, PageScan)
	if err != nil {
		t.Fatal(err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2", "1"}) || !slices.Equal(result.Missing, []string{"audit.log"}) {
		t.Fatalf("requests %v, missing %v", refs, result.Missing)
	}
}

// A file that cannot be read is reported, not hidden behind the client's
// departure.
func TestSearchLogReportsDamageAfterCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	unreadable := errors.New("the file cannot be read")
	files := []logFile{{path: "audit.log", err: unreadable}}
	if _, err := search(ctx, &held{files: files}, nil, Query{}, 100, PageScan); !errors.Is(err, unreadable) {
		t.Fatalf("search error %v, want the unreadable file's", err)
	}
}
