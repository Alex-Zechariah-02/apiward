// The eviction path serves the eviction reserve alone: an event of any
// other kind is refused before it is stamped or queued.

package audit

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestEvictionPathRefusesOtherKinds(t *testing.T) {
	t.Parallel()
	a := OpenAudit(filepath.Join(t.TempDir(), "audit.log"), Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles})
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	err := a.commitEviction(context.Background(), Event{Kind: RequestRejected}, 0)
	if !errors.Is(err, errAuditFailed) {
		t.Fatalf("commitEviction of a %s event = %v, want errAuditFailed", RequestRejected, err)
	}
}
