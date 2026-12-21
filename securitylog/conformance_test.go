// The shared conformance list (securitylogtest) run once against a real
// folder: rotated names, reading names back, the listing in both age orders,
// the pack header comment and every header read.

package securitylog_test

import (
	"cmp"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

func TestLogConformance(t *testing.T) {
	t.Parallel()
	t.Run("names", conformNames)
	t.Run("parsed", conformParsed)
	t.Run("listed", conformListed)
	t.Run("packed", conformPacked)
	t.Run("headers", conformHeaders)
}

func conformNames(t *testing.T) {
	for _, tc := range securitylogtest.Names() {
		if name := securitylog.RotatedName(securitylogtest.Active, tc.At); name != tc.Name {
			t.Errorf("RotatedName(%q, %s) = %q, want %q", securitylogtest.Active, tc.At, name, tc.Name)
		}
	}
}

// Every case is a file in one folder, beside a folder named like a rotated
// file, which is not one: Scan lists exactly the rotated files. Windows
// refuses a colon in a file name, so there that case cannot exist.
func conformParsed(t *testing.T) {
	dir := t.TempDir()
	var cases []securitylogtest.Parsed
	for _, tc := range securitylogtest.ParsedNames() {
		if runtime.GOOS == "windows" && strings.Contains(tc.Name, ":") {
			t.Logf("%q is not a Windows file name", tc.Name)
			continue
		}
		writeFile(t, filepath.Join(dir, tc.Name), "")
		cases = append(cases, tc)
	}
	folder := securitylog.RotatedName(securitylogtest.Active, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC))
	if err := os.Mkdir(filepath.Join(dir, folder), 0o700); err != nil {
		t.Fatal(err)
	}
	files, err := securitylog.Scan(dir, filepath.Join(dir, securitylogtest.Active))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]securitylog.File{}
	for _, f := range files {
		listed[f.Name] = f
	}
	if _, ok := listed[folder]; ok {
		t.Errorf("Scan listed the folder %q", folder)
	}
	for _, tc := range cases {
		f, ok := listed[tc.Name]
		if ok != tc.Rotated {
			t.Errorf("Scan listed %q: %v, want %v", tc.Name, ok, tc.Rotated)
			continue
		}
		if ok && (f.Packed != tc.Packed || f.Number != tc.Number || !f.Rotated.Equal(tc.Time) || f.Dir != dir) {
			t.Errorf("%q read as {Packed:%v Number:%d Rotated:%s Dir:%s}, want {%v %d %s %s}",
				tc.Name, f.Packed, f.Number, f.Rotated, f.Dir, tc.Packed, tc.Number, tc.Time, dir)
		}
	}
}

// Both logs sort a folder by age, a plain copy before its packed copy, and
// list one file per plain name.
func conformListed(t *testing.T) {
	c := securitylogtest.Listed()
	dir := t.TempDir()
	for _, name := range c.Files {
		writeFile(t, filepath.Join(dir, name), "")
	}
	for _, tc := range []struct {
		order securitylog.Order
		want  []string
	}{{securitylog.LowFirst, c.LowFirst}, {securitylog.HighFirst, c.HighFirst}} {
		files, err := securitylog.Scan(dir, filepath.Join(dir, securitylogtest.Active))
		if err != nil {
			t.Fatal(err)
		}
		slices.SortFunc(files, func(a, b securitylog.File) int {
			return cmp.Or(tc.order.Compare(a, b), cmp.Compare(rank(a.Packed), rank(b.Packed)))
		})
		files = slices.CompactFunc(files, func(a, b securitylog.File) bool { return a.Plain() == b.Plain() })
		var names []string
		for _, f := range files {
			names = append(names, f.Name)
		}
		if !slices.Equal(names, tc.want) {
			t.Errorf("order %d listed %v, want %v", tc.order, names, tc.want)
		}
	}
}

// The case's comment describes its content: times of the first and last
// records, SHA-256 and size. A gzip file in a real folder carries it.
func conformPacked(t *testing.T) {
	c := securitylogtest.Packed()
	lines := strings.Split(strings.TrimSuffix(c.Content, "\n"), "\n")
	sum := sha256.Sum256([]byte(c.Content))
	h := securitylog.Header{First: recordTime(t, lines[0]), Last: recordTime(t, lines[len(lines)-1]),
		Digest: hex.EncodeToString(sum[:]), Bytes: int64(len(c.Content))}
	path := filepath.Join(t.TempDir(), c.Name+securitylog.PackedSuffix)
	writePacked(t, path, h.Comment())
	if comment := readComment(t, path); comment != c.Comment {
		t.Errorf("packed comment %q, want %q", comment, c.Comment)
	}
}

func conformHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "header-case.gz")
	for i, tc := range securitylogtest.Headers() {
		writePacked(t, path, tc.Comment)
		h, err := securitylog.ParseComment(readComment(t, path), math.MaxInt64)
		if !tc.Accepted {
			if err == nil {
				t.Errorf("case %d (%s): accepted, want a refusal", i, tc.Why)
			}
			continue
		}
		if err != nil {
			t.Errorf("case %d: %q refused: %v", i, tc.Comment, err)
			continue
		}
		if !h.First.Equal(tc.First) || !h.Last.Equal(tc.Last) || h.Digest != tc.SHA256 || h.Bytes != tc.Bytes {
			t.Errorf("case %d: read {%s %s %s %d}, want {%s %s %s %d}", i, h.First, h.Last, h.Digest, h.Bytes, tc.First, tc.Last, tc.SHA256, tc.Bytes)
		}
	}
}

func rank(packed bool) int {
	if packed {
		return 1
	}
	return 0
}

func recordTime(t *testing.T, line string) time.Time {
	t.Helper()
	var record struct {
		Time time.Time `json:"time"`
	}
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatal(err)
	}
	return record.Time
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writePacked(t *testing.T, path, comment string) {
	t.Helper()
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(out)
	zw.Comment = comment
	_, err = zw.Write([]byte("{}\n"))
	if err := errors.Join(err, zw.Close(), out.Close()); err != nil {
		t.Fatal(err)
	}
}

func readComment(t *testing.T, path string) string {
	t.Helper()
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	zr, err := gzip.NewReader(in)
	if err != nil {
		t.Fatal(err)
	}
	return zr.Comment
}
