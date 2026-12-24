// Restore retries after interrupted staging and preserves unverified files.

package operator

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func restoreFixture(t *testing.T, o *operatorContext) map[string]string {
	t.Helper()
	installDatabase(t, o.config.Database)
	backup := filepath.Join(filepath.Dir(o.config.Database), "backup.db")
	if code, err := runBackup(o, map[string]string{"output": backup}); code != 0 || err != nil {
		t.Fatalf("backup: exit %d, %v", code, err)
	}
	o.close()
	o.audit = nil
	return map[string]string{"backup": backup}
}

func TestRestoreRetainsLiveDatabase(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"fresh", "empty stage from interrupted restore"} {
		t.Run(name, func(t *testing.T) {
			o := testOperator(t)
			flags := restoreFixture(t, o)
			live := o.config.Database
			staging := live + ".restore"
			if name != "fresh" {
				if err := store.CreatePrivate(staging); err != nil {
					t.Fatal(err)
				}
			}
			before, _, _, err := fileDigest(live)
			if err != nil {
				t.Fatal(err)
			}
			if code, err := runRestore(o, flags); code != 0 || err != nil {
				t.Fatalf("restore: exit %d, %v", code, err)
			}
			if _, err := os.Stat(staging); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("staging was not cleared: %v", err)
			}
			retired, err := filepath.Glob(live + ".replaced-*")
			if err != nil || len(retired) != 1 {
				t.Fatalf("retired databases %v: %v", retired, err)
			}
			if digest, _, _, err := fileDigest(retired[0]); err != nil || digest != before {
				t.Fatalf("the retired database changed: %v", err)
			}
			db := openFixture(t, live)
			var mode string
			if err := db.QueryRow(`SELECT mode FROM deployment`).Scan(&mode); err != nil || mode != store.ModeRecovery {
				t.Fatalf("restored database mode %q: %v", mode, err)
			}
		})
	}
}

func TestRestorePreservesUnverifiedStage(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	flags := restoreFixture(t, o)
	staging := o.config.Database + ".restore"
	const content = "unrelated data"
	if err := os.WriteFile(staging, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, err := runRestore(o, flags); code != 1 || err == nil || !errors.Is(err, errUnverifiedStaging) {
		t.Fatalf("restore with an unverified stage: exit %d, %v", code, err)
	}
	assertFile(t, staging, content)
}

// A restore canceled before its cutover replaces nothing: the live database
// and the staged copy stay as they were.
func TestRestoreAbortsBeforeCutoverWhenCanceled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	live, staging := filepath.Join(dir, "live.db"), filepath.Join(dir, "live.db"+restoreSuffix)
	for _, path := range []string{live, staging} {
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if retired, err := promote(ctx, staging, live, time.Now()); retired != "" || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled cutover: retired %q, %v", retired, err)
	}
	for _, path := range []string{live, staging} {
		if data, err := os.ReadFile(path); err != nil || string(data) != path {
			t.Fatalf("%s holds %q after a canceled cutover: %v", path, data, err)
		}
	}
}
