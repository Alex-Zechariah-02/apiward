// Security log discovery and cursor identity across active-file replacement.

package monitor

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestLogFilesRechecksRotationSnapshot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		marker bool
		older  bool
	}{
		{name: "empty"},
		{name: "marker", marker: true},
		{name: "empty with older file", older: true},
		{name: "marker with older file", marker: true, older: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			active := filepath.Join(t.TempDir(), "audit.log")
			if tc.older {
				writeAuditFile(t, active+".1", 1, 2, "")
			}
			writeAuditFile(t, active, 3, 4, "")
			snapshot, err := audit.ListFiles(active, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(active, active+".2"); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(active, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.marker {
				prependMarker(t, active, "audit.log.2")
			}
			first := true
			files, missing, _, err := logFiles(active, func() (audit.Listing, error) {
				if first {
					first = false
					return snapshot, nil
				}
				return audit.ListFiles(active, "")
			})
			want := []string{active, active + ".2"}
			if tc.older {
				want = append(want, active+".1")
			}
			if err != nil || !slices.Equal(files, want) || len(missing) != 0 {
				t.Fatalf("rotation after listing: files %v, missing %v, error %v", files, missing, err)
			}
		})
	}
}

// rotate moves active to <name>.<n> and writes a new active file whose first
// record names it, as the writer does at a rotation.
func rotate(active string, n int) error {
	name := fmt.Sprintf("audit.log.%d", n)
	if err := os.Rename(active, filepath.Join(filepath.Dir(active), name)); err != nil {
		return err
	}
	marker := `{"event_id":"rotation","kind":"audit.rotated","file":"` + name + `"}` + "\n"
	return os.WriteFile(active, []byte(marker), 0o600)
}

// pack writes path's content to path.gz as the one-member format a packed
// audit file keeps: the AW extra field holds the member's compressed
// length, which lands at bytes 16-19 once the member's size is known.
func pack(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	zw.Extra = []byte("AW\x04\x00\x00\x00\x00\x00")
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(out.Bytes()[16:20], uint32(out.Len()))
	if err := os.WriteFile(path+securitylog.PackedSuffix, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// prependMarker writes an audit.rotated first record naming previous before path's records.
func prependMarker(t *testing.T, path, previous string) {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	marker := `{"event_id":"rotation","kind":"audit.rotated","file":"` + previous + `"}` + "\n"
	if err := os.WriteFile(path, append([]byte(marker), content...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLogFilesFollowsRepeatedRotations(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	rotations := 0
	list := func() (audit.Listing, error) {
		rotated, err := audit.ListFiles(active, "")
		if err != nil || rotations == 3 {
			return rotated, err
		}
		rotations++
		return rotated, rotate(active, rotations)
	}
	files, missing, _, err := logFiles(active, list)
	want := []string{active, active + ".3", active + ".2", active + ".1"}
	if err != nil || !slices.Equal(files, want) || len(missing) != 0 {
		t.Fatalf("repeated rotations: files %v, missing %v, error %v", files, missing, err)
	}
}

func TestLogFilesStopsAtMaxListings(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	listings := 0
	list := func() (audit.Listing, error) {
		rotated, err := audit.ListFiles(active, "")
		if err != nil {
			return audit.Listing{}, err
		}
		listings++
		return rotated, rotate(active, listings)
	}
	files, missing, _, err := logFiles(active, list)
	if !errors.Is(err, errRotating) || files != nil || missing != nil || listings != maxListings {
		t.Fatalf("rotation at every listing: files %v, missing %v, error %v after %d listings", files, missing, err, listings)
	}
}

func TestLogFilesIncludesEmptyRotationPredecessor(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	if err := os.Rename(active, active+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(active, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	files, missing, _, err := LogFiles(active, "")
	if err != nil || !slices.Equal(files, []string{active, active + ".1"}) || len(missing) != 0 {
		t.Fatalf("empty rotation: files %v, missing %v, error %v", files, missing, err)
	}
	result, err := Search(t.Context(), files, nil, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(result.Items), []string{"2", "1"}) {
		t.Fatalf("rotated records = %v, error %v", refsOf(result.Items), err)
	}
}

func TestSecurityLogScanKeepsOpenedIdentity(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	file, err := audit.OpenLog(active)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := os.Rename(active, active+".1"); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 3, 4, "")
	var result Result
	budget := int64(PageScan)
	done, err := scanLogFile(t.Context(), file, "audit.log", -1, Query{}, 1, &budget, &result)
	if err != nil || !done || result.Next == nil || len(result.Items) != 1 {
		t.Fatalf("scan = %+v, done %t, error %v", result, done, err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2"}) || result.Next.First != "e-1" {
		t.Fatalf("scanned requests %v with cursor identity %q; want [2] and e-1", refs, result.Next.First)
	}
	rest, err := Search(t.Context(), []string{active, active + ".1"}, result.Next, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(rest.Items), []string{"1"}) || rest.Next != nil {
		t.Fatalf("resumed records = %v, next %v, error %v", refsOf(rest.Items), rest.Next, err)
	}
}

// The archiver packing the oldest file while the folder is listed gives a
// listing that names neither copy; the next listing finds the packed copy.
func TestLogFilesFindsAPackedOldestFile(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	at := time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC)
	oldest := securitylog.RotatedName(active, at)
	newer := securitylog.RotatedName(active, at.Add(time.Hour))
	writeAuditFile(t, oldest, 1, 2, "")
	writeAuditFile(t, newer, 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	// Each file starts with the record naming the file rotated before it.
	for path, previous := range map[string]string{active: filepath.Base(newer), newer: filepath.Base(oldest)} {
		prependMarker(t, path, previous)
	}
	packed := false
	list := func() (audit.Listing, error) {
		rotated, err := audit.ListFiles(active, "")
		if err != nil || packed {
			return rotated, err
		}
		packed = true
		pack(t, oldest)
		if err := os.Remove(oldest); err != nil {
			return audit.Listing{}, err
		}
		// The listing taken mid-move names neither copy.
		return audit.Listing{Files: rotated.Files[1:]}, nil
	}
	files, missing, _, err := logFiles(active, list)
	want := []string{active, newer, oldest + securitylog.PackedSuffix}
	if err != nil || !slices.Equal(files, want) || len(missing) != 0 {
		t.Fatalf("packed oldest: files %v, missing %v, error %v", files, missing, err)
	}
	result, err := Search(t.Context(), files, nil, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(result.Items), []string{"6", "5", "4", "3", "2", "1"}) {
		t.Fatalf("packed oldest records = %v, error %v", refsOf(result.Items), err)
	}
}

// An oldest file that cannot be read stays listed; the scan reports it.
func TestLogFilesLeavesADamagedOldestFileToTheScan(t *testing.T) {
	t.Parallel()
	active := filepath.Join(t.TempDir(), "audit.log")
	oldest := securitylog.RotatedName(active, time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC))
	damaged := oldest + securitylog.PackedSuffix
	if err := os.WriteFile(damaged, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 1, 2, "")
	prependMarker(t, active, filepath.Base(oldest))
	files, missing, _, err := LogFiles(active, "")
	if err != nil || !slices.Equal(files, []string{active, damaged}) || len(missing) != 0 {
		t.Fatalf("damaged oldest: files %v, missing %v, error %v", files, missing, err)
	}
}

// An unlisted archive folder (a regular file in its place) leaves the oldest file's absent predecessor missing.
func TestLogFilesNamesAFileOfAnUnlistedArchive(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"active", "rotated"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			active := filepath.Join(dir, "audit.log")
			archive := filepath.Join(dir, "archive-file")
			if err := os.WriteFile(archive, []byte("a file, not a folder\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			writeAuditFile(t, active, 1, 2, "")
			predecessor := "audit.log.1"
			if name == "rotated" {
				writeAuditFile(t, active+".2", 3, 4, "")
				prependMarker(t, active+".2", "audit.log.1")
				predecessor = "audit.log.2"
			}
			prependMarker(t, active, predecessor)
			if _, missing, _, err := LogFiles(active, archive); err != nil || !slices.Equal(missing, []string{"audit.log.1"}) {
				t.Fatalf("unlisted archive: missing %v, error %v", missing, err)
			}
			if _, missing, _, err := LogFiles(active, ""); err != nil || len(missing) != 0 {
				t.Fatalf("listed archive: missing %v, error %v", missing, err)
			}
		})
	}
}
