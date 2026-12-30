// Values the log takes from its callers stay the caller's: stamping an event
// leaves the caller's address list as it was, the privacy key is the log's
// own copy, and a packed file refuses a negative offset instead of panicking.

package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

func TestStampKeepsCallerAddresses(t *testing.T) {
	a := &AuditLog{privacy: Privacy{Mode: AddressPrefix}}
	in := []AddressCount{{Address: "192.0.2.10", Count: 1}}
	if got := a.stamp(Event{Addresses: in}); got.Addresses[0].Address != "192.0.2.0/24" {
		t.Fatalf("stamped address %q", got.Addresses[0].Address)
	}
	if in[0].Address != "192.0.2.10" {
		t.Fatalf("stamping rewrote the caller's address to %q", in[0].Address)
	}
}

func TestOpenCopiesPrivacyKey(t *testing.T) {
	key := []byte(strings.Repeat("k", MinAddressKey))
	a := OpenAudit(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: 1 << 20, MaxFiles: 2, Privacy: Privacy{Mode: AddressHash, Key: key}})
	t.Cleanup(func() { _ = a.Close(context.Background()) })
	before := a.privacy.address("192.0.2.10")
	key[0] = 'x'
	if after := a.privacy.address("192.0.2.10"); after != before {
		t.Fatal("changing the caller's key changed the log's hashes")
	}
}

func TestPackedReadAtRefusesNegativeOffset(t *testing.T) {
	var packed bytes.Buffer
	if _, err := writeBlocks(&packed, strings.NewReader("line\n"), gzip.Header{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "audit.log.gz")
	if err := os.WriteFile(path, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := filecheck.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPacked(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("a negative offset panicked: %v", r)
		}
	}()
	if _, err := p.ReadAt(make([]byte, 4), -1); err == nil {
		t.Fatal("a negative offset was read")
	}
}
