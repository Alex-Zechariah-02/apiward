// An operator command reconciles admissions in rotated files the gateway
// archived before a crash; the command reads the archive folder and moves
// nothing.

package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/audittest"
)

func TestOperatorReconcilesArchivedAdmission(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	o.config.AuditOutcomeWindow = time.Minute
	o.config.AuditStorage.Archive = filepath.Join(filepath.Dir(o.config.Database), "archive")
	if err := os.Mkdir(o.config.AuditStorage.Archive, 0o700); err != nil {
		t.Fatal(err)
	}
	// The crashed gateway's last synced record: an admission in a rotated
	// file already moved to the archive, with no outcome after it.
	id := audit.NewRequestID()
	log := audittest.NewLog(9)
	log.Batch(audittest.Admitted(id))
	if err := os.WriteFile(filepath.Join(o.config.AuditStorage.Archive, "audit.log.1"), log.Content(), 0o600); err != nil {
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

func TestOperatorKeepsArchivedOutcome(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	o.config.AuditOutcomeWindow = time.Minute
	o.config.AuditStorage.Archive = filepath.Join(filepath.Dir(o.config.Database), "archive")
	if err := os.Mkdir(o.config.AuditStorage.Archive, 0o700); err != nil {
		t.Fatal(err)
	}
	// The older rotated file holding the admission stayed in the log folder
	// while the later one holding its outcome moved to the archive.
	id := audit.NewRequestID()
	log := audittest.NewLog(9)
	log.Batch(audittest.Admitted(id))
	admitted := log.Rotate()
	log.Batch(audittest.Forwarded(id))
	forwarded := log.Rotate()
	if err := os.WriteFile(filepath.Join(filepath.Dir(o.config.AuditLog), admitted.Name), admitted.Content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.config.AuditStorage.Archive, forwarded.Name), forwarded.Content, 0o600); err != nil {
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
			t.Fatalf("audit log holds %s for request %s", audit.RequestUnknown, id)
		}
	}
}
