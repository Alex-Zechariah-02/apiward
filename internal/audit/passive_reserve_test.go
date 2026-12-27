// An operator command's log uses the reserve the gateway left on a full disk.

package audit

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func TestPassiveLogReleasesGatewayReserve(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "audit.log")
	const size = 64 << 10
	if err := securitylog.MakeReserve(t.Context(), reserveName(path), size); err != nil {
		t.Fatal(err)
	}
	log := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true, Passive: true,
		Storage: Storage{Archive: filepath.Join(filepath.Dir(path), "archive"), Reserve: size}})
	t.Cleanup(func() {
		if err := log.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if err := log.OpenErr(); err != nil {
		t.Fatal(err)
	}
	if !log.releaseReserve() {
		t.Fatal("the passive log found no reserve to release")
	}
	if _, err := os.Stat(reserveName(path)); !os.IsNotExist(err) {
		t.Fatalf("the reserve file is still there: %v", err)
	}
}
