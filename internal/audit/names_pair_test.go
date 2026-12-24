// Two rotated files of one plain name, one plain and one packed: copies of one
// file list once, different files both, and the archiver makes no such pair.

package audit

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestListingShowsBothFilesOfOneName(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		second string // the request that the plain file holds; the packed one holds "a"
		want   int
	}{"copies": {"a", 1}, "different": {"b", 2}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path, archive := filepath.Join(t.TempDir(), "audit.log"), t.TempDir()
			at := time.Now().UTC()
			plain := securitylog.RotatedName(filepath.Join(archive, "audit.log"), at)
			seedEvents(t, plain, Event{Kind: RequestForwarded, RequestID: "a", Time: at})
			if _, err := pack(t.Context(), plain, archive, unboundedArchive); err != nil {
				t.Fatal(err)
			}
			seedEvents(t, plain, Event{Kind: RequestForwarded, RequestID: tc.second, Time: at})
			if files, err := RotatedFiles(path, archive); err != nil || len(files) != tc.want {
				t.Errorf("listed %v (%v), want %d", files, err, tc.want)
			}
		})
	}
}

// The archive holds a different file under the other form of the name, as after
// a clock set back and a change of gateway.audit_compress.
func TestArchiveRefusesTheOtherFormOfAName(t *testing.T) {
	t.Parallel()
	for name, plain := range map[string]bool{"packed beside plain": false, "plain beside packed": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live, archive := t.TempDir(), t.TempDir()
			at := time.Now().UTC()
			held := securitylog.RotatedName(filepath.Join(archive, "audit.log"), at)
			seedEvents(t, held, Event{Kind: RequestForwarded, RequestID: "a", Time: at})
			if plain {
				if _, err := pack(t.Context(), held, archive, unboundedArchive); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(held); err != nil {
					t.Fatal(err)
				}
			}
			rotated := securitylog.RotatedName(filepath.Join(live, "audit.log"), at)
			seedEvents(t, rotated, Event{Kind: RequestForwarded, RequestID: "b", Time: at})
			r := &archiver{log: &AuditLog{}, dir: archive, plain: plain, ctx: t.Context()}
			if _, err := r.store(securitylog.File{Name: filepath.Base(rotated), Dir: live}, archive); !errors.Is(err, errNameTaken) {
				t.Fatalf("storing beside a different file of that name: %v, want %v", err, errNameTaken)
			}
			if entries, err := os.ReadDir(archive); err != nil || len(entries) != 1 {
				t.Errorf("%d files in the archive (%v), want the one it held", len(entries), err)
			}
		})
	}
}
