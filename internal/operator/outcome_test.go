// An operator command records the request outcomes an unclean gateway stop
// left unknown before it writes its own records and audit.closed.

package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestOperatorRecordsUnknownOutcomes(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	o.config.AuditOutcomeWindow = time.Minute
	// The crashed gateway's last record: an admission synced without an
	// outcome or a clean-stop marker.
	id := audit.NewRequestID()
	seed, err := json.Marshal(audit.Event{Schema: audit.EventSchema, Time: time.Now().UTC(), Kind: audit.RequestAdmitted, RequestID: id})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(o.config.AuditLog, append(seed, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	if code, err := runBackup(o, map[string]string{"output": output}); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	data, err := os.ReadFile(o.config.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
		var event audit.Event
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Kind == audit.RequestUnknown && event.RequestID == id {
			return
		}
	}
	t.Fatalf("audit log holds no %s for request %s", audit.RequestUnknown, id)
}
