// Packed files whose gzip members declare a zero size are refused: a
// reader could otherwise loop or skip records.

package audit

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestPackedRejectsZeroSizeFirstMember(t *testing.T) {
	content := append(bytes.Repeat([]byte{'A'}, blockSize), 'B')
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader(content), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	packedBytes := packed.Bytes()
	first := int(binary.LittleEndian.Uint32(packedBytes[lengthAt : lengthAt+4]))
	binary.LittleEndian.PutUint32(packedBytes[first-4:first], 0)
	path := filepath.Join(t.TempDir(), "audit.log"+securitylog.PackedSuffix)
	if err := os.WriteFile(path, packedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err == nil {
		if cerr := reader.Close(); cerr != nil {
			t.Errorf("close %s: %v", path, cerr)
		}
		t.Fatal("a zero-sized first member was accepted")
	}
}

// Covers the len(p.blocks) > 0 arm of the empty-block check.
func TestPackedRejectsZeroSizeLastMember(t *testing.T) {
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, bytes.NewReader([]byte{'A'}), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	if _, err := writeBlocks(&packed, bytes.NewReader(nil), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log"+securitylog.PackedSuffix)
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenLog(path)
	if err == nil {
		if cerr := reader.Close(); cerr != nil {
			t.Errorf("close %s: %v", path, cerr)
		}
		t.Fatal("a zero-sized last member was accepted")
	}
	if !errors.Is(err, errEmptyBlock) {
		t.Fatalf("error %q: want %q", err, "is empty")
	}
}
