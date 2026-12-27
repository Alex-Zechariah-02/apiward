// An empty database with the schema of a version, for a seed to fill.

package storetest

import (
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// empty keeps the file of an empty database by schema version: the migrations
// are most of the work of a seed, and they give the same file each time.
var empty = struct {
	sync.Mutex
	files map[int][]byte
}{files: map[int][]byte{}}

// Create makes an empty database with the schema of version at path, private
// as the gateway makes it (store.CheckPrivate).
func Create(t testing.TB, path string, version int) {
	t.Helper()
	data := migrated(t, version)
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// migrated is the file of an empty database after the migrations up to version.
func migrated(t testing.TB, version int) []byte {
	t.Helper()
	empty.Lock()
	defer empty.Unlock()
	if data, found := empty.files[version]; found {
		return data
	}
	path := filepath.Join(t.TempDir(), "empty.db")
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Errorf("closing database: %v", err)
		}
	}()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := store.ApplyMigrations(t.Context(), tx, 0, version); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	empty.files[version] = data
	return data
}
