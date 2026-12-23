// An archive folder that cannot be listed leaves its files unread: a listing
// names an evicted predecessor, and a search reports the folder.

package monitor

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestLogFilesNamesAnEvictedFileOfAnUnlistedArchive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	prependMarker(t, active, "audit.log.2")
	archive := filepath.Join(dir, "archive")
	for path, content := range map[string]string{active + ".2.evicted": "", archive: "a file, not a folder\n"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, missing, _, err := LogFiles(active, archive); err != nil || !slices.Equal(missing, []string{"audit.log.2"}) {
		t.Errorf("unlisted archive: missing %v, error %v", missing, err)
	}
	if _, missing, _, err := LogFiles(active, ""); err != nil || len(missing) != 0 {
		t.Errorf("no archive: missing %v, error %v", missing, err)
	}
}

// The answer rests on the last listing, so that one says whether the archive
// folder was listed.
func TestLastListingReportsTheArchive(t *testing.T) {
	t.Parallel()
	failed := errors.New("archive folder not listed")
	for _, tc := range []struct {
		name        string
		first, last error
	}{
		{name: "lost", last: failed},
		{name: "restored", first: failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			// An empty active file makes logFiles list again.
			if err := os.WriteFile(active, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			want := tc.last != nil
			listings := 0
			_, _, unlisted, err := logFiles(active, func() (audit.Listing, error) {
				listings++
				if listings == 1 {
					return audit.Listing{Unlisted: tc.first}, nil
				}
				return audit.Listing{Unlisted: tc.last}, nil
			})
			if err != nil || unlisted != want || listings != 2 {
				t.Errorf("listing: unlisted %t after %d listings, error %v; want %t after 2", unlisted, listings, err, want)
			}

			rounds := 0
			result, err := searchLog(t.Context(), active, func() ([]string, []string, bool, error) {
				rounds++
				if rounds == 1 {
					// The rotation discards this round.
					return []string{active}, nil, tc.first != nil, rotate(active, 1)
				}
				return []string{active, active + ".1"}, nil, tc.last != nil, nil
			}, nil, Query{}, 100, PageScan)
			if err != nil || result.Unlisted != want || rounds != 2 {
				t.Errorf("search: unlisted %t after %d rounds, error %v; want %t after 2", result.Unlisted, rounds, err, want)
			}
		})
	}
}
