// Backup retry after a completed copy whose audit record was lost.

package operator

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup retry: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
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
	if code, err := runBackup(o, flags); code != 1 || err == nil || !errors.Is(err, errBackupExists) {
		t.Fatalf("changed backup retry: exit %d, %v", code, err)
	}
}

// Restore refuses a manifest with another revision, so a retry must not call that backup written.
func TestBackupRetryChecksTheManifest(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	output := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	flags := map[string]string{"output": output}
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	manifest, err := backupChecks(output)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Revision++
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath(output), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := runBackup(o, flags); code != 1 || !errors.Is(err, errBackupExists) {
		t.Fatalf("retry with a wrong manifest: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	if got := backupRecords(t, o.config.AuditLog); got != 1 {
		t.Errorf("%d %s records, want 1", got, backupKind)
	}
}

// A second backup to the same name after the database changed is refused: the
// first file is no recovery point for the change, and it stays as it was.
func TestBackupRetryRefusesOlderSnapshot(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	output := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	flags := map[string]string{"output": output}
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	first, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	execFixture(t, o.config.Database, `INSERT INTO administrator VALUES ('second', 1, '$argon2id$fixture', 'active', 1, 0)`)
	if code, err := runBackup(o, flags); code != 1 || !errors.Is(err, errBackupExists) {
		t.Fatalf("backup of a changed database to the same name: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	if got := backupRecords(t, o.config.AuditLog); got != 1 {
		t.Errorf("%d %s records, want 1", got, backupKind)
	}
	if kept, err := os.ReadFile(output); err != nil || !bytes.Equal(kept, first) {
		t.Errorf("the first backup changed (%v)", err)
	}
	if found, err := present(output + partialSuffix); err != nil || found {
		t.Errorf("the compared snapshot stayed: %t, %v", found, err)
	}
}

// A comparison with a finished backup leaves an operator's own copy under the
// staging name alone, whether the backup still matches or not.
func TestBackupRetryKeepsStagedCopy(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	output := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	flags := map[string]string{"output": output}
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	saved, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	staged := output + partialSuffix
	if err := os.WriteFile(staged, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	kept := func(step string) {
		t.Helper()
		if found, err := os.ReadFile(staged); err != nil || !bytes.Equal(found, saved) {
			t.Fatalf("%s: the staged copy changed (%v)", step, err)
		}
		if files, err := filepath.Glob(staged + "*"); err != nil || len(files) != 1 {
			t.Fatalf("%s: files %v, %v; want only the staged copy", step, files, err)
		}
	}
	if code, err := runBackup(o, flags); code != 0 || err != nil {
		t.Fatalf("retry of an equal backup: exit %d, %v", code, err)
	}
	kept("equal backup")
	if err := o.close(); err != nil {
		t.Fatal(err)
	}
	o.audit = nil
	execFixture(t, o.config.Database, `INSERT INTO administrator VALUES ('second', 1, '$argon2id$fixture', 'active', 1, 0)`)
	if code, err := runBackup(o, flags); code != 1 || !errors.Is(err, errBackupExists) {
		t.Fatalf("retry of an older backup: exit %d, %v", code, err)
	}
	kept("older backup")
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
