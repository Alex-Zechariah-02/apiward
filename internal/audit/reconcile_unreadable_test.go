// Recovery after an unclean stop counts the complete lines it cannot decode,
// so a damaged record in the scanned span is reported, not skipped unseen.

package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnfinishedCountsUnreadableLines(t *testing.T) {
	t.Parallel()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	content := fmt.Sprintf("{\"kind\":%q,\"request_id\":\"r1\",\"time\":%q}\nnot a record\n{\"kind\":%q,\"request_id\":\"r2\",\"time\":%q}\n",
		RequestAdmitted, at, RequestAdmitted, at)
	path := filepath.Join(t.TempDir(), "audit.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	pending, unreadable, closed, err := unfinished(path, int64(len(content)), time.Minute)
	if err != nil || closed {
		t.Fatalf("unfinished: closed %v, err %v", closed, err)
	}
	if unreadable != 1 || len(pending) != 2 {
		t.Fatalf("unreadable %d, pending %d; want 1 and 2", unreadable, len(pending))
	}
}
