// A damaged database is refused with SQLite's own finding.

package operator

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestIntegrityFindingIsNamed(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "damaged.db")
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	db, err := store.Connect(t.Context(), path, store.JournalDelete)
	if err != nil {
		t.Fatal(err)
	}
	// A row that breaks its own table's rule: a finding, not a failed query.
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE broken (n INTEGER CHECK (n > 0)); PRAGMA ignore_check_constraints = ON; INSERT INTO broken VALUES (-1)"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	var broken *brokenDatabase
	if err := checkDatabaseFile(t.Context(), path, true); !errors.As(err, &broken) || broken.finding == "" {
		t.Fatalf("a damaged database gave %v", err)
	}
}
