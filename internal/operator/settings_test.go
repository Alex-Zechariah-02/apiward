// A command opens the audit log with every setting the gateway gives it.

package operator

import (
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

func TestAuditSettingsCarryTheConfig(t *testing.T) {
	t.Parallel()
	storage := audit.Storage{Archive: "archive", ArchiveBytes: 1, Plain: true, MinFree: 2, Reserve: 3}
	settings := Config{AuditMaxBytes: 4, AuditMaxFiles: 5, AuditOutcomeWindow: time.Second, AuditStorage: storage,
		AuditWhenFull: audit.FullRefuse, AuditAppend: true}.auditSettings(func([]byte) (string, []byte, error) { return "", nil, nil })
	if settings.Storage != storage {
		t.Errorf("storage %+v, want %+v", settings.Storage, storage)
	}
	if !settings.Passive {
		t.Error("a command would run the archiver")
	}
	// A command waits for each record, records no client address, serves no request
	// that a stalled writer would have to refuse, and checked the names before.
	unused := []string{"Queue", "Window", "Privacy", "Timeout", "CheckPath"}
	value := reflect.ValueOf(settings)
	for i := range value.NumField() {
		name := value.Type().Field(i).Name
		if value.Field(i).IsZero() != slices.Contains(unused, name) {
			t.Errorf("audit setting %s is %v", name, value.Field(i))
		}
	}
}

func TestRunRefusesUnknownCommand(t *testing.T) {
	t.Parallel()
	if code, err := Run("unknown", Config{}, nil); code != 1 || err == nil || err.Error() != "unknown operator command" {
		t.Fatalf("exit %d, %v", code, err)
	}
}
