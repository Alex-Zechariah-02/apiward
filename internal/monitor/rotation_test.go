// Security log discovery and cursor identity across active-file replacement.

package monitor

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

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
// audit file keeps, described in its header: the AW extra field holds the member's compressed
// length, which lands at bytes 16-19 once the member's size is known.
func pack(t testing.TB, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	zw.Extra = []byte("AW\x04\x00\x00\x00\x00\x00")
	sum := sha256.Sum256(data)
	at := time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)
	zw.Comment = securitylog.Header{First: at, Last: at, Digest: hex.EncodeToString(sum[:]), Bytes: int64(len(data))}.Comment()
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

// replacePacked replaces path by its packed form.
func replacePacked(t testing.TB, path string) {
	t.Helper()
	pack(t, path)
	if err := os.Remove(path); err != nil {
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
	marker := `{"event_id":"rotation-` + previous + `","kind":"audit.rotated","file":"` + previous + `"}` + "\n"
	if err := os.WriteFile(path, append([]byte(marker), content...), 0o600); err != nil {
		t.Fatal(err)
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
	files, missing, err := listLog(active, "")
	if err != nil || !slices.Equal(files, []string{active, active + ".1"}) || len(missing) != 0 {
		t.Fatalf("empty rotation: files %v, missing %v, error %v", files, missing, err)
	}
	result, err := searchPaths(t.Context(), files, nil, Query{}, 100, PageScan)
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
	w := &walk{log: audit.Snapshot{Path: active, Active: file}, file: file}
	w.files = entries(w.log)
	if err := w.scan(t.Context(), -1, Query{}, 1, PageScan, &result); err != nil || result.Next == nil || len(result.Items) != 1 {
		t.Fatalf("scan = %+v, error %v", result, err)
	}
	if refs := refsOf(result.Items); !slices.Equal(refs, []string{"2"}) || result.Next.First != "e-1" {
		t.Fatalf("scanned requests %v with cursor identity %q; want [2] and e-1", refs, result.Next.First)
	}
	rest, err := searchPaths(t.Context(), []string{active, active + ".1"}, result.Next, Query{}, 100, PageScan)
	if err != nil || !slices.Equal(refsOf(rest.Items), []string{"1"}) || rest.Next != nil {
		t.Fatalf("resumed records = %v, next %v, error %v", refsOf(rest.Items), rest.Next, err)
	}
}

// An oldest file that cannot be read stays listed and fails the search that
// reaches it, not one that stops before it.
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
	files, missing, err := listLog(active, "")
	if err == nil || !slices.Equal(files, []string{active, damaged}) || len(missing) != 0 {
		t.Fatalf("damaged oldest: files %v, missing %v, error %v; want both files and an error", files, missing, err)
	}
	result, err := folderWalk(active, "").search(t.Context(), nil, Query{}, 1, PageScan)
	if err != nil || len(result.Items) != 1 || result.Next == nil {
		t.Fatalf("a page before the damaged file: %d requests, next %v, error %v", len(result.Items), result.Next, err)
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
			if _, missing, err := listLog(active, archive); err != nil || !slices.Equal(missing, []string{"audit.log.1"}) {
				t.Fatalf("unlisted archive: missing %v, error %v", missing, err)
			}
			if _, missing, err := listLog(active, ""); err != nil || len(missing) != 0 {
				t.Fatalf("listed archive: missing %v, error %v", missing, err)
			}
		})
	}
}
