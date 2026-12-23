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
			snapshot, err := audit.RotatedFiles(active, "")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(active, active+".2"); err != nil {
				t.Fatal(err)
			}
			var content string
			if tc.marker {
				content = `{"event_id":"rotation","kind":"audit.rotated","file":"audit.log.2"}` + "\n"
			}
			if err := os.WriteFile(active, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			first := true
			files, missing, err := logFiles(active, func() ([]securitylog.File, error) {
				if first {
					first = false
					return snapshot, nil
				}
				return audit.RotatedFiles(active, "")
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

func TestLogFilesFollowsRepeatedRotations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	rotations := 0
	list := func() ([]securitylog.File, error) {
		rotated, err := audit.RotatedFiles(active, "")
		if err != nil || rotations == 3 {
			return rotated, err
		}
		rotations++
		return rotated, rotate(active, rotations)
	}
	files, missing, err := logFiles(active, list)
	want := []string{active, active + ".3", active + ".2", active + ".1"}
	if err != nil || !slices.Equal(files, want) || len(missing) != 0 {
		t.Fatalf("repeated rotations: files %v, missing %v, error %v", files, missing, err)
	}
}

func TestLogFilesStopsAtMaxListings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	writeAuditFile(t, active, 1, 2, "")
	listings := 0
	list := func() ([]securitylog.File, error) {
		rotated, err := audit.RotatedFiles(active, "")
		if err != nil {
			return nil, err
		}
		listings++
		return rotated, rotate(active, listings)
	}
	files, missing, err := logFiles(active, list)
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
	files, missing, err := LogFiles(active, "")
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
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	at := time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC)
	oldest := securitylog.RotatedName(active, at)
	newer := securitylog.RotatedName(active, at.Add(time.Hour))
	writeAuditFile(t, oldest, 1, 2, "")
	writeAuditFile(t, newer, 3, 4, "")
	writeAuditFile(t, active, 5, 6, "")
	// Each file starts with the record naming the file rotated before it.
	for path, previous := range map[string]string{active: filepath.Base(newer), newer: filepath.Base(oldest)} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		head := `{"event_id":"rotation","kind":"audit.rotated","file":"` + previous + `"}` + "\n"
		if err := os.WriteFile(path, append([]byte(head), content...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	packed := false
	list := func() ([]securitylog.File, error) {
		rotated, err := audit.RotatedFiles(active, "")
		if err != nil || packed {
			return rotated, err
		}
		packed = true
		pack(t, oldest)
		if err := os.Remove(oldest); err != nil {
			return nil, err
		}
		// The listing taken mid-move names neither copy.
		return rotated[1:], nil
	}
	files, missing, err := logFiles(active, list)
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
	dir := t.TempDir()
	active := filepath.Join(dir, "audit.log")
	oldest := securitylog.RotatedName(active, time.Date(2026, 12, 20, 9, 15, 4, 0, time.UTC))
	damaged := oldest + securitylog.PackedSuffix
	if err := os.WriteFile(damaged, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, active, 1, 2, "")
	content, err := os.ReadFile(active)
	if err != nil {
		t.Fatal(err)
	}
	head := `{"event_id":"rotation","kind":"audit.rotated","file":"` + filepath.Base(oldest) + `"}` + "\n"
	if err := os.WriteFile(active, append([]byte(head), content...), 0o600); err != nil {
		t.Fatal(err)
	}
	files, missing, err := LogFiles(active, "")
	if err != nil || !slices.Equal(files, []string{active, damaged}) || len(missing) != 0 {
		t.Fatalf("damaged oldest: files %v, missing %v, error %v", files, missing, err)
	}
}
