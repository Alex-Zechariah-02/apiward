// The shared limits (securitylogtest) against this log's own constants:
// the file size and count, the queue an in-flight count derives and the
// room kept for acknowledged records, the archiver's period, the space
// retry and the reserve pause.

package audit

import (
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog/securitylogtest"
)

func TestSharedLimits(t *testing.T) {
	t.Parallel()
	shared := securitylogtest.Shared()
	if DefaultAuditBytes != shared.FileBytes {
		t.Errorf("DefaultAuditBytes = %d, want %d", DefaultAuditBytes, shared.FileBytes)
	}
	if DefaultAuditFiles != shared.Files {
		t.Errorf("DefaultAuditFiles = %d, want %d", DefaultAuditFiles, shared.Files)
	}
	if got := QueueSize(shared.InFlight); got != shared.Queue {
		t.Errorf("QueueSize(%d) = %d, want %d", shared.InFlight, got, shared.Queue)
	}
	if got := RecordRoom(shared.Queue); got != shared.Notes {
		t.Errorf("RecordRoom(%d) = %d, want %d", shared.Queue, got, shared.Notes)
	}
	if archiveCheck != shared.Period {
		t.Errorf("archiveCheck = %s, want %s", archiveCheck, shared.Period)
	}
	if spaceRetry != shared.Retry {
		t.Errorf("spaceRetry = %s, want %s", spaceRetry, shared.Retry)
	}
	if defaultReservePause != shared.Pause {
		t.Errorf("defaultReservePause = %s, want %s", defaultReservePause, shared.Pause)
	}
}
