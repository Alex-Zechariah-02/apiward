// Recovery after an unclean stop counts the complete lines it cannot decode,
// so a damaged record in the scanned span is reported, not skipped unseen.

package audit

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUnfinishedCountsUnreadableLines(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	content := fmt.Sprintf("{\"kind\":%q,\"request_id\":\"r1\",\"time\":%q}\nnot a record\n{\"kind\":%q,\"request_id\":\"r2\",\"time\":%q}\n",
		RequestAdmitted, at, RequestAdmitted, at)
	path := filepath.Join(t.TempDir(), "audit.log")
	found, err := unfinished(strings.NewReader(content), path, int64(len(content)), time.Minute, nil)
	if err != nil || found.closed {
		t.Fatalf("unfinished: closed %v, err %v", found.closed, err)
	}
	if found.unreadable != 1 || len(found.pending) != 1 || found.pending[0].RequestID != "r2" {
		t.Fatalf("unreadable %d, pending %d; want 1 and only r2", found.unreadable, len(found.pending))
	}
}
