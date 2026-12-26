// Searches of the security logs that a gateway of schema 9 left: the requests
// each finds, and what it says of the files it cannot read.

package monitor

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestSearchReadsSchema9(t *testing.T) {
	t.Parallel()
	const (
		archived = "audit-2026-12-26T17-11-30.590.log"
		copied   = "audit-2026-12-26T17-11-30.561.log"
	)
	for name, tc := range map[string]struct {
		fixture string
		gone    []string
		want    []string // newest first
		missing []string
		away    bool // the archive is not the log's own
	}{
		"clean stop":          {fixture: "clean", want: []string{"a allowed"}},
		"unclean stop":        {fixture: "unclean", want: []string{"a allowed"}},
		"signed rotation":     {fixture: "rotation-signed", want: []string{"c allowed", "a allowed"}},
		"replaced file":       {fixture: "recovered-replaced", want: []string{"a allowed"}},
		"space again":         {fixture: "recovered-space", want: []string{"a allowed"}},
		"torn record":         {fixture: "recovered-torn", want: []string{"a unknown"}},
		"compressed copy":     {fixture: "copies", gone: []string{copied}, want: []string{"a allowed"}},
		"missing archive":     {fixture: "archive-missing", want: []string{"c allowed"}, missing: []string{archived}, away: true},
		"another archive":     {fixture: "archive-changed", want: []string{"c allowed"}, missing: []string{archived}, away: true},
		"documented eviction": {fixture: "evicted", want: []string{"c allowed", "d allowed", "a allowed"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := audittest.Open(t, tc.fixture, tc.gone...)
			settings := audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: 64, Append: true}
			if _, err := os.Stat(audit.ArchiveFile(path)); err == nil {
				settings.Archive = audit.DefaultArchive(path)
			}
			log := audit.OpenAudit(path, settings)
			t.Cleanup(func() {
				if err := log.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			result, err := SearchLog(t.Context(), log, nil, Query{}, 100, PageScan)
			if err != nil || result.Stale != nil {
				t.Fatalf("error %v, stale %v", err, result.Stale)
			}
			var got []string
			for _, item := range result.Items {
				got = append(got, strings.TrimRight(item.RequestID, "01")+" "+item.Decision)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("found %v, want %v", got, tc.want)
			}
			if !slices.Equal(result.Missing, tc.missing) || result.Unlisted != tc.away || result.Unreadable != 0 {
				t.Errorf("missing %v, archive away %t, %d unreadable; want %v, %t, 0", result.Missing, result.Unlisted, result.Unreadable, tc.missing, tc.away)
			}
		})
	}
}
