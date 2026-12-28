// Rollback failures must never allow the next write or reserve release.

package audit

import (
	"errors"
	"os"
	"testing"
)

type correctiontest struct {
	*os.File
	fail   string
	synced int
}

func (f *correctiontest) Truncate(end int64) error {
	if f.fail == "truncate" {
		return diskFullError()
	}
	return f.File.Truncate(end)
}

func (f *correctiontest) Sync() error {
	if f.fail == "sync" {
		return diskFullError()
	}
	if err := f.File.Sync(); err != nil {
		return err
	}
	f.synced++
	return nil
}

func TestRollbackFailureStopsRetry(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"truncate", "sync"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			a := recoveryLog(t)
			end := recoverySeed(t, a)
			if _, err := a.file.WriteAt([]byte("partial"), end); err != nil {
				t.Fatal(err)
			}
			file := &correctiontest{File: a.file, fail: operation}
			err := a.retry(file, diskFullError(), func() error {
				t.Fatal("retried suspect file")
				return nil
			}, func() bool {
				t.Fatal("spent reserve")
				return true
			})
			if !errors.Is(err, diskFullError()) || spaceError(err) {
				t.Fatalf("%s error allowed space recovery: %v", operation, err)
			}
			if operation == "sync" {
				assertFileSize(t, a, end)
			}
		})
	}
}

func TestRetryAfterPartialWrite(t *testing.T) {
	t.Parallel()
	for name, failures := range map[string]int{"initial": 1, "exact": 2, "reserve": 3} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := recoveryLog(t)
			end := recoverySeed(t, a)
			file := &correctiontest{File: a.file}
			attempts, released := 0, false
			write := func() error {
				assertFileSize(t, a, end)
				if file.synced != attempts {
					t.Fatalf("attempt %d after %d rollback syncs", attempts+1, file.synced)
				}
				attempts++
				if attempts <= failures {
					if _, err := file.WriteAt([]byte("partial"), end); err != nil {
						t.Fatal(err)
					}
					return diskFullError()
				}
				return a.exact([]byte("ok\n"))
			}
			release := func() bool {
				assertFileSize(t, a, end)
				if attempts != 2 || file.synced != 2 || released {
					t.Fatalf("reserve after %d attempts and %d syncs", attempts, file.synced)
				}
				released = true
				return true
			}
			err := a.retry(file, write(), write, release)
			if released != (failures > 1) || file.synced != failures {
				t.Fatalf("reserve released %v, synced %d", released, file.synced)
			}
			if failures == 3 {
				if !spaceError(err) {
					t.Fatalf("persistent failure: %v", err)
				}
				assertFileSize(t, a, end)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertFileSize(t, a, end+3)
		})
	}
}
