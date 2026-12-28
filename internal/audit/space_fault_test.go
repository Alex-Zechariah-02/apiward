//go:build faultinject

// The fault build's write errors: ENOSPC on a regular file, and faults that
// apply to the request records they name.

package audit

import (
	"errors"
	"os"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestSpaceReplaceWriteENOSPCResumesOnCleanFile(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	a.evictReservePath = evictReserveName(a.path)
	if err := securitylog.MakeReserve(t.Context(), a.evictReservePath, fillStep/2); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-full-evict-reserve")
	if err := a.failWrite(errors.New("injected I/O error"), "sync_failed"); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	if a.currentHealth() != healthNoSpace || a.Recoveries() != 0 {
		t.Errorf("replacement write ENOSPC: health = %d, recoveries = %d, want no-space and no recovery", a.currentHealth(), a.Recoveries())
	}
	assertFileSize(t, a, 0)
	before, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatalf("eviction after replacement write ENOSPC: %v", err)
	}
	a.retrySpace()
	after, err := os.Stat(a.path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Error("retry replaced the clean file even though it could be used")
	}
	assertReplacement(t, a, end)
}

// The fault points for request records match the records as the log encodes
// them, and no other.
func TestFaultMatchesRequestRecords(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	for _, test := range []struct{ point, kind, other string }{
		{"audit-partial", RequestAdmitted, RequestForwarded},
		{"audit-fail-outcome", RequestForwarded, RequestAdmitted},
	} {
		t.Run(test.point, func(t *testing.T) {
			t.Setenv("GATEWAY_FAULT", test.point)
			for kind, fails := range map[string]bool{test.kind: true, test.other: false} {
				a := recoveryLog(t)
				data := a.encode(nil, 0, []*auditEntry{{event: Event{Kind: kind}}})
				err := fault.WriteAudit(a.file, data, 0, (*os.File).Sync)
				if (err != nil) != fails {
					t.Errorf("writing %s: %v, want a failure %t", kind, err, fails)
				}
			}
		})
	}
}

func TestSpaceEvictionENOSPCTruncatesPrefilledFile(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	if err := a.reserve(end + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := a.file.WriteAt([]byte("partial eviction"), end); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-full")
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); !spaceError(err) {
		t.Fatalf("eviction: %v, want ENOSPC", err)
	}
	assertFileSize(t, a, end)
	if a.filled != end || a.currentHealth() != healthNoSpace {
		t.Errorf("after eviction ENOSPC: filled end = %d, health = %d, want %d and no-space", a.filled, a.currentHealth(), end)
	}

	t.Setenv("GATEWAY_FAULT", "audit-full-evict-reserve")
	a.retrySpace()
	if a.Failed() {
		t.Fatal("log stayed unavailable after space returned")
	}
	a.evictReservePath = evictReserveName(a.path)
	if err := securitylog.MakeReserve(t.Context(), a.evictReservePath, fillStep/2); err != nil {
		t.Fatal(err)
	}
	if err := a.writeEviction(recoveryEntry(a, KindEvicted, "older.log")); err != nil {
		t.Fatalf("healthy eviction could not retry after ENOSPC: %v", err)
	}
	if a.currentHealth() != healthNoSpace || fileExists(a.evictReservePath) {
		t.Error("healthy eviction did not enter no-space and release the eviction reserve")
	}
	assertFileSize(t, a, a.size)
}
