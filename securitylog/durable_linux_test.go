// A failed data sync reaches the caller.

package securitylog_test

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestSyncDataReportsFailedSync(t *testing.T) {
	t.Parallel()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = read.Close()
		_ = write.Close()
	})
	// fdatasync(2) refuses a pipe with EINVAL.
	if err := securitylog.SyncData(write); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("SyncData on a pipe = %v, want %v", err, syscall.EINVAL)
	}
}
