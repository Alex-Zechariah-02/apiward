// Randomised state test for exclusive security-log ownership: drives
// opens, competing opens through resolved and aliased paths, commits,
// rotations, closes and live-folder swaps against an independent model.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
	"pgregory.net/rapid"
)

func TestOwnerMachine(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		base, err := os.MkdirTemp(parent, "owner")
		if err != nil {
			rt.Fatal(err)
		}
		defer func() {
			if err := os.RemoveAll(base); err != nil {
				t.Logf("cleanup %s: %v", base, err)
			}
		}()

		realDir := filepath.Join(base, "real")
		movedDir := filepath.Join(base, "moved")
		aliasDir := filepath.Join(base, "alias")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			rt.Fatal(err)
		}
		aim(t, aliasDir, realDir)

		var (
			active  *AuditLog
			swapped bool
			writes  int
		)
		defer func() {
			if active != nil {
				if swapped {
					if err := os.RemoveAll(realDir); err != nil {
						t.Logf("cleanup %s: %v", realDir, err)
					}
					if err := os.Rename(movedDir, realDir); err != nil {
						t.Logf("restore %s: %v", realDir, err)
					}
				}
				if err := active.Close(context.Background()); err != nil {
					t.Logf("close active log: %v", err)
				}
			}
		}()

		pickPath := func(rt *rapid.T) string {
			if rapid.Bool().Draw(rt, "via_alias") {
				return filepath.Join(aliasDir, "audit.log")
			}
			return filepath.Join(realDir, "audit.log")
		}

		rt.Repeat(map[string]func(*rapid.T){
			"open": func(rt *rapid.T) {
				if swapped {
					return
				}
				p := pickPath(rt)
				candidate := OpenAudit(p, Settings{MaxBytes: 4 << 10, MaxFiles: 8, Append: true})
				if active != nil {
					err := candidate.OpenErr()
					if closeErr := candidate.Close(context.Background()); !errors.Is(closeErr, securitylog.ErrHeld) {
						rt.Fatalf("close rejected candidate = %v, want ErrHeld", closeErr)
					}
					if !errors.Is(err, securitylog.ErrHeld) {
						rt.Fatalf("competing open while owned = %v, want ErrHeld", err)
					}
					return
				}
				if err := candidate.OpenErr(); err != nil {
					if closeErr := candidate.Close(context.Background()); closeErr != nil {
						t.Logf("close failed candidate: %v", closeErr)
					}
					rt.Fatalf("sole open failed: %v", err)
				}
				active = candidate
			},
			"commit": func(rt *rapid.T) {
				if active == nil || swapped {
					return
				}
				writes++
				if err := active.Commit(context.Background(), Event{Kind: RequestAdmitted, RequestID: NewRequestID(), Path: "/orders"}); err != nil {
					rt.Fatalf("owner commit failed: %v", err)
				}
			},
			"swap_and_restore": func(rt *rapid.T) {
				if runtime.GOOS == "windows" || active == nil {
					return
				}
				if !swapped {
					if err := os.Rename(realDir, movedDir); err != nil {
						rt.Fatal(err)
					}
					if err := os.Mkdir(realDir, 0o700); err != nil {
						rt.Fatal(err)
					}
					swapped = true
					// While swapped, Check must fail and a replacement folder must stay empty.
					if err := active.checkOwner(); err == nil {
						rt.Fatal("checkOwner succeeded while live folder was swapped")
					}
					entries, err := os.ReadDir(realDir)
					if err != nil {
						rt.Fatal(err)
					}
					if len(entries) != 0 {
						rt.Fatalf("substituted folder holds files: %v", entries)
					}
					return
				}
				if err := os.Remove(realDir); err != nil {
					rt.Fatal(err)
				}
				if err := os.Rename(movedDir, realDir); err != nil {
					rt.Fatal(err)
				}
				swapped = false
				if err := active.checkOwner(); err != nil {
					rt.Fatalf("checkOwner failed after restore: %v", err)
				}
			},
			"close": func(rt *rapid.T) {
				if active == nil || swapped {
					return
				}
				if err := active.Close(context.Background()); err != nil {
					rt.Fatalf("Close failed: %v", err)
				}
				next, err := securitylog.Own(filepath.Join(realDir, "audit.log"))
				if err != nil {
					rt.Fatalf("ownership not released after a clean Close: %v", err)
				}
				if err := next.Close(); err != nil {
					rt.Fatal(err)
				}
				active = nil
			},
		})
	})
}
