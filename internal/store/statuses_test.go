// The candidate statuses the package exports are the statuses the schema's
// candidate CHECK constraint admits.

package store

import (
	"slices"
	"strings"
	"testing"
)

func TestCandidateStatusesMatchTheSchema(t *testing.T) {
	t.Parallel()
	db := memory(t, func(s string) string { return s })
	var ddl string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'candidate'`).Scan(&ddl); err != nil {
		t.Fatal(err)
	}
	const list = "status IN ("
	at := strings.Index(ddl, list)
	if at < 0 {
		t.Fatalf("candidate schema holds no %q: %s", list, ddl)
	}
	rest := ddl[at+len(list):]
	end := strings.IndexByte(rest, ')')
	if end < 0 {
		t.Fatalf("candidate status list is not closed: %s", ddl)
	}
	var got []string
	for quoted := range strings.SplitSeq(rest[:end], ",") {
		got = append(got, strings.Trim(strings.TrimSpace(quoted), "'"))
	}
	if !slices.Equal(got, CandidateStatuses()) {
		t.Fatalf("schema lists %v, CandidateStatuses returns %v", got, CandidateStatuses())
	}
}
