// The size a compressed file's header states is bounded before anything
// reads that many bytes.

package audit

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestReadPackedRefusesBadSize(t *testing.T) {
	dir := t.TempDir()
	content := make([]byte, 1<<20)
	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])
	for _, size := range []string{"100000000000", "-1", "ten", "1e9"} {
		path := filepath.Join(dir, "audit-"+size+".log.gz")
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Comment = "first=2026-11-25T00:00:00Z last=2026-11-25T00:00:01Z sha256=" + digest + " bytes=" + size
		if _, err := zw.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if packed, err := ReadPacked(path); !errors.Is(err, securitylog.SizeError{Limit: MaxAuditBytes}) {
			t.Errorf("bytes=%s: ReadPacked gave %v, size %d", size, err, packed.Bytes)
		}
		report, err := VerifyChain([]string{path}, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := path + ": " + filepath.Base(path) + ": the size in its gzip header is not 0 to"
		if report.Records != 0 || !strings.Contains(strings.Join(report.Problems, "\n"), want) {
			t.Errorf("bytes=%s: verify read %d records, problems %v, want %q", size, report.Records, report.Problems, want)
		}
	}
}

func TestReadPackedRefusesBadTimes(t *testing.T) {
	dir := t.TempDir()
	empty := sha256.Sum256(nil)
	digest := hex.EncodeToString(empty[:])
	cases := []struct {
		name, comment, cause string
		want                 error
	}{
		{"bad-first", "first=not-a-time last=2026-11-25T00:00:01Z sha256=", "invalid first time in its gzip header", securitylog.ErrFirstTime},
		{"bad-last", "first=2026-11-25T00:00:00Z last=not-a-time sha256=", "invalid last time in its gzip header", securitylog.ErrLastTime},
	}
	for _, tc := range cases {
		path := filepath.Join(dir, "audit-"+tc.name+".log.gz")
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		zw.Comment = tc.comment + digest + " bytes=0"
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if packed, err := ReadPacked(path); !errors.Is(err, tc.want) {
			t.Errorf("%s: ReadPacked gave %v: %+v", tc.name, err, packed)
		}
		report, err := VerifyChain([]string{path}, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := path + ": " + filepath.Base(path) + ": " + tc.cause
		if !strings.Contains(strings.Join(report.Problems, "\n"), want) {
			t.Errorf("%s: verify problems %v, want %q", tc.name, report.Problems, want)
		}
	}
}
