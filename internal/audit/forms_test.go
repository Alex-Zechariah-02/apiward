// The copy comparison looks only at the ends of two forms of a rotated file;
// the version check must look at every form before it lets a write go on.
package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// TestNewestSchemaOfEachForm writes two forms of the newest rotated file with
// equal ends: only the schema record in the middle differs, so the files count
// as copies while the packed one holds a record this version cannot continue.
func TestNewestSchemaOfEachForm(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	rotated := securitylog.RotatedName(path, time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC))
	record := func(schema int) string {
		s := fmt.Sprintf(`{"schema":%d,"kind":"audit.loss","pad":"`, schema)
		return s + strings.Repeat("p", 120-len(s)) + `"}` + "\n"
	}
	head := strings.Repeat("h\n", 2500)
	tail := strings.Repeat("t\n", 2500)
	if err := os.WriteFile(rotated, []byte(head+record(9)+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), filepath.Base(rotated))
	if err := os.WriteFile(src, []byte(head+record(10)+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := describe(t.Context(), src, KindArchived)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.Create(rotated + securitylog.PackedSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writePacked(t.Context(), src, out, e); err != nil {
		t.Fatal(err)
	}
	s := Settings{MaxBytes: DefaultAuditBytes, MaxFiles: 4, Passive: true, Append: true}
	a := OpenAudit(path, s)
	openErr := a.OpenErr()
	closeErr := a.Close(t.Context())
	want := "security log " + path + " has schema 10, which this version cannot continue"
	if openErr == nil || openErr.Error() != want {
		t.Fatalf("open: %v, want %s", openErr, want)
	}
	if !errors.As(closeErr, new(*SchemaError)) {
		t.Errorf("close: %v, want the same refusal", closeErr)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("active created")
	}
}
