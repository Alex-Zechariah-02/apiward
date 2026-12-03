// Backup retry after a completed copy whose audit record was lost.

package operator

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestBackupRetryRecordsCompleteOutput(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	output := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	flags := map[string]string{"output": output}
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	o.close()
	o.audit = nil
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup retry: exit %d, %v", code, err)
	}
	o.close()
	o.audit = nil
	if got := backupRecords(t, o.config.AuditLog); got != 2 {
		t.Fatalf("%d operator.backup records, want 2", got)
	}

	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	data[0] ^= 1
	if err := os.WriteFile(output, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := runBackup(o, flags); code != 1 || err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("changed backup retry: exit %d, %v", code, err)
	}
}

func backupRecords(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
		var event audit.Event
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event.Kind == "operator.backup" {
			records++
		}
	}
	return records
}
