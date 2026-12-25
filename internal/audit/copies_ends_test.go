// A snapshot's listing tells copies of one file from different files of its
// name by their ends, so it reads little and stops with its reader.

package audit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestSnapshotTellsCopiesByTheirEnds(t *testing.T) {
	t.Parallel()
	content := func(first, last string) string {
		line := `{"event_id":"%s","kind":"request.admitted"}` + "\n"
		return fmt.Sprintf(line, first) + strings.Repeat(fmt.Sprintf(line, "same"), 8*endBytes/len(line)) + fmt.Sprintf(line, last)
	}
	for name, tc := range map[string]struct {
		archived string
		want     int
	}{
		"copies":                {content("a", "z"), 1},
		"another first record":  {content("b", "z"), 2},
		"another last record":   {content("a", "y"), 2},
		"another size":          {content("a", "z") + content("a", "z"), 2},
		"copy with a zero tail": {content("a", "z") + strings.Repeat("\x00", 2*endBytes), 1},
	} {
		for _, packed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, packed %t", name, packed), func(t *testing.T) {
				t.Parallel()
				a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
				shut(t, a) // so no archiver settles the pair
				at := time.Now().Add(-time.Hour)
				held := securitylog.RotatedName(filepath.Join(archive, "audit.log"), at)
				err := errors.Join(os.WriteFile(securitylog.RotatedName(path, at), []byte(content("a", "z")), 0o600), os.WriteFile(held, []byte(tc.archived), 0o600))
				if err == nil && packed {
					if _, err = pack(t.Context(), held, archive, unboundedArchive); err == nil {
						err = os.Remove(held)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := a.Snapshot(t.Context(), func(s Snapshot) error {
					if len(s.Files) != tc.want || s.Compared > 4*endBytes {
						t.Errorf("%d files listed after %d bytes, want %d after at most %d", len(s.Files), s.Compared, tc.want, 4*endBytes)
					}
					return s.Active.Close()
				}); err != nil {
					t.Fatal(err)
				}
				gone, cancel := context.WithCancel(t.Context())
				cancel()
				if err := a.Snapshot(gone, func(s Snapshot) error { return s.Active.Close() }); !errors.Is(err, context.Canceled) {
					t.Errorf("a snapshot for a reader that left: %v, want %v", err, context.Canceled)
				}
			})
		}
	}
}

// One file that both folders hold under a link is one file, whatever its size.
func TestSnapshotReadsNoLinkedFile(t *testing.T) {
	t.Parallel()
	a, path, archive := archiving(t, Settings{MaxBytes: 1 << 20, MaxFiles: 8, Append: true})
	shut(t, a)
	rotated := securitylog.RotatedName(path, time.Now().Add(-time.Hour))
	seedEvents(t, rotated, Event{Kind: RequestForwarded, RequestID: "a"})
	if err := os.Link(rotated, filepath.Join(archive, filepath.Base(rotated))); err != nil {
		t.Fatal(err)
	}
	if err := a.Snapshot(t.Context(), func(s Snapshot) error {
		if len(s.Files) != 1 || s.Compared != 0 {
			t.Errorf("%d files listed after %d bytes, want 1 after none", len(s.Files), s.Compared)
		}
		return s.Active.Close()
	}); err != nil {
		t.Fatal(err)
	}
}
