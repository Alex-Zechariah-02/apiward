//go:build faultinject

// The writer on a full disk: what it writes, keeps and gives up at each step.

package audit

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestReserveRetryWritesExactBatch(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	a.reservePath = reserveName(a.path)
	if err := securitylog.MakeReserve(t.Context(), a.reservePath, 4096); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-full-reserve")
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, internalBatch); err != nil {
		t.Fatal(err)
	}
	if a.size <= end || a.seq != 4 || fileExists(a.reservePath) {
		t.Fatalf("end %d, sequence %d, reserve held %v", a.size, a.seq, fileExists(a.reservePath))
	}
	assertFileSize(t, a, a.size)
}

// No space for the fill is no reason to spend the reserve while the batch fits.
func TestFullFillKeepsReserve(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	a := recoveryLog(t)
	end := recoverySeed(t, a)
	a.prefill = true
	a.reservePath = reserveName(a.path)
	if err := securitylog.MakeReserve(t.Context(), a.reservePath, 4096); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "audit-full-fill")
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, internalBatch); err != nil {
		t.Fatal(err)
	}
	if a.Failed() || a.size <= end || !fileExists(a.reservePath) {
		t.Fatalf("unavailable %v, end %d, reserve held %v", a.Failed(), a.size, fileExists(a.reservePath))
	}
	assertFileSize(t, a, a.size)
}

func TestFailedRollbackReplacesFile(t *testing.T) {
	// Serial: the fault switch applies to the entire process.
	for operation, point := range map[string]string{"truncate": "audit-full", "sync": "audit-full-rollback"} {
		t.Run(operation, func(t *testing.T) {
			a := recoveryLog(t)
			end := recoverySeed(t, a)
			a.reservePath = reserveName(a.path)
			if err := securitylog.MakeReserve(t.Context(), a.reservePath, 4096); err != nil {
				t.Fatal(err)
			}
			if operation == "truncate" {
				read, err := os.Open(a.path)
				if err := errors.Join(err, a.file.Close()); err != nil {
					t.Fatal(err)
				}
				a.file = read
			}
			a.replaced = time.Now() // no replacement hides the refusal
			t.Setenv("GATEWAY_FAULT", point)
			err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, internalBatch)
			if !errors.Is(err, errDown) || a.currentHealth() != healthDown || !fileExists(a.reservePath) {
				t.Errorf("failed rollback: %v, health %d, reserve held %v", err, a.currentHealth(), fileExists(a.reservePath))
			}
			t.Setenv("GATEWAY_FAULT", "")
			a.replace()
			assertReplacement(t, a, end)
		})
	}
}
