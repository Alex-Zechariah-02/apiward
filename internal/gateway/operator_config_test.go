// The operator commands get every setting of the gateway they need, so a
// command acts on the deployment's audit log as the gateway does.

package gateway

import (
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// operatorSettings is a configuration that gives a value to every setting
// the operator commands take.
func operatorSettings(t *testing.T, archive string) nativeConfig {
	t.Helper()
	cfg, err := parseConfig(configDocument(t, t.TempDir(), func(s map[string]any) {
		g := gatewaytest.Section(s, "gateway")
		g["audit_archive"] = archive
		g["audit_archive_max_bytes"] = 128 << 20
		g["audit_compress"] = false
		g["audit_min_free_percent"] = 20
		g["audit_reserve_bytes"] = 2 << 20
		g["audit_when_full"] = audit.FullRefuse
		g["audit_prefill"] = false
		d := gatewaytest.Section(s, "data")
		d["read_header_timeout"] = "2s"
		d["write_timeout"] = "5s"
	}))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestOperatorConfigCarriesOutcomeWindow(t *testing.T) {
	t.Parallel()
	cfg := operatorSettings(t, filepath.Join(t.TempDir(), "archive"))
	if got := operatorConfig(cfg).AuditOutcomeWindow; got != 24*time.Second {
		t.Fatalf("operator outcome window %v, want 24s", got)
	}
}

func TestOperatorConfigCarriesArchive(t *testing.T) {
	t.Parallel()
	archive := filepath.Join(t.TempDir(), "archive")
	want := audit.Storage{Archive: archive, ArchiveBytes: 128 << 20, Plain: true, MinFree: 20, Reserve: 2 << 20}
	if got := operatorConfig(operatorSettings(t, archive)).AuditStorage; got != want {
		t.Fatalf("operator audit storage %+v, want %+v", got, want)
	}
}

func TestOperatorConfigLeavesNoSettingOut(t *testing.T) {
	t.Parallel()
	value := reflect.ValueOf(operatorConfig(operatorSettings(t, filepath.Join(t.TempDir(), "archive"))))
	for i := range value.NumField() {
		if value.Field(i).IsZero() {
			t.Errorf("operator setting %s was not set", value.Type().Field(i).Name)
		}
	}
}
