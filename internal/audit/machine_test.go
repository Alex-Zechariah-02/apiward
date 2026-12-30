// The rig of the state machine tests: one or two logs, their folders and the
// disks that hold their archive, in a synctest bubble that a random sequence of
// records, faults, stops and waits acts on. After each step the folders are read
// without the package and compared with the small model in machine_model_test.go.
// A longer search: go test -run Machine -rapid.checks=N.

package audit

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
)

// A normal run stays short. RAPID_CHECKS and -rapid.checks still decide: the
// one is looked for here, the other is parsed after this.
func TestMain(m *testing.M) {
	if _, chosen := os.LookupEnv("RAPID_CHECKS"); !chosen {
		if err := flag.Set("rapid.checks", "2"); err != nil {
			panic(err)
		}
	}
	m.Run()
}

// The sizes of the machines' logs: small, so that a few records rotate a file and
// a few files fill the folders.
const (
	fileBytes    = 4 << 10 // the setting's lower bound
	reserveBytes = 64
	outcomeLimit = time.Minute
)

// keyName names the key that signs the checkpoints.
const keyName = "key"

func key() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)) }

// rig is the folders of one sequence and the logs that use them.
type rig struct {
	*disks
	units []*unit
	ctx   context.Context
	group int    // the steps so far: records of one step have no order
	armed string // the file whose presence arms a build's fault point; "" for none
}

// machine runs random sequences of the actions that build returns on names'
// logs, each in its own bubble. With back, the logs run for a while before some of
// them in another bubble, whose clock is an hour ahead: the clock is then set back.
func machine(t *testing.T, names []string, back bool, build func(*rig) map[string]func(*rapid.T)) {
	t.Helper()
	parent := t.TempDir()
	rapid.Check(t, func(t *rapid.T) {
		r := newRig(t, parent, names)
		if back && rapid.Bool().Draw(t, "clock set back") {
			rapid.SyncTest(t, func(t *rapid.T) {
				synctest.Sleep(time.Hour)
				r.start(t)
				r.commit(t)
				r.check(t)
				for _, u := range r.units {
					u.stop(t)
				}
			})
		}
		rapid.SyncTest(t, func(t *rapid.T) {
			r.start(t)
			actions := build(r)
			actions[""] = r.check
			t.Repeat(actions)
			r.finish(t)
		})
	})
}

// start starts the logs in the bubble of t, which ends with them.
func (r *rig) start(t *rapid.T) {
	r.ctx = t.Context()
	t.Cleanup(func() { r.discard(t) })
	for _, u := range r.units {
		u.open(t)
	}
}

func newRig(t *rapid.T, parent string, names []string) *rig {
	t.Helper()
	base, err := os.MkdirTemp(parent, "rig")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(base); err != nil {
			t.Errorf("removing the folders: %v", err)
		}
	})
	r := &rig{disks: newDisks(filepath.Join(base, "now"))}
	plain := rapid.Bool().Draw(t, "plain")
	for _, name := range names {
		u := newUnit(r, name)
		u.s = Settings{MaxBytes: fileBytes, MaxFiles: 4, WhenFull: FullEvict, OutcomeWindow: outcomeLimit,
			Storage: Storage{Plain: plain, Reserve: reserveBytes, ArchiveBytes: 3 << 10}}
		if plain {
			u.s.ArchiveBytes = 3 * fileBytes
		}
		if err := os.MkdirAll(u.live, 0o700); err != nil {
			t.Fatal(err)
		}
		r.units = append(r.units, u)
	}
	return r
}

// open starts u's log on the folders as they are.
func (u *unit) open(t *rapid.T) {
	u.valve = &valve{}
	u.heal(t)
	u.s.Archive = u.r.path(u.path)
	u.s.Signer = func(message []byte) (string, []byte, error) {
		if hook := u.signed; hook != nil {
			u.signed = nil
			hook()
		}
		return keyName, ed25519.Sign(key(), message), nil
	}
	synctest.Sleep(20 * time.Millisecond) // no start comes in the time of the last rotated name
	u.expect(t)
	u.claim(t)
	u.log = openWith(u.active(), u.s, u.valve.open)
	if err := u.log.OpenErr(); err != nil {
		t.Fatalf("%s does not start: %v", u.name, err)
	}
	synctest.Wait()
}

// stop closes u's log. A log that works reports nothing left.
func (u *unit) stop(t *rapid.T) {
	sound := !u.log.Failed() && !u.stalled
	err := u.log.Close(u.r.ctx)
	switch {
	case !sound:
	case u.gap && !errors.Is(err, errRefused):
		t.Fatalf("%s lost an outcome and stops with %v", u.name, err)
	case err == nil:
	case errors.Is(err, errRefused) && (u.gap || u.vague):
		sound = false
	case errors.Is(err, errStorageFull) && !u.evicts():
		sound = false // a log that keeps every file can have no room for its last records
	default:
		t.Fatalf("%s does not stop cleanly: %v", u.name, err)
	}
	u.stopped(sound)
}

// discard ends the bubble's goroutines.
func (r *rig) discard(t *rapid.T) {
	for _, u := range r.units {
		if u.log == nil {
			continue
		}
		if err := u.log.Close(context.Background()); err != nil {
			t.Logf("%s at the end: %v", u.name, err)
		}
		u.log = nil
	}
}

// image copies the folders to next, as a crash at this moment leaves them.
func (r *rig) image(next string) error {
	return filepath.WalkDir(r.base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name, err := filepath.Rel(r.base, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return os.MkdirAll(filepath.Join(next, name), 0o700)
		}
		if strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".lock") {
			return nil // an unfinished copy or active lock file
		}
		// The archiver holds a file for its deletion now and then.
		file, err := filecheck.Open(path)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(file)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(next, name), data, 0o600)
	})
}

// revert ends every log and puts the folders of image next in place.
func (r *rig) revert(t *rapid.T, next string) {
	for _, u := range r.units {
		if err := u.log.Close(r.ctx); err != nil {
			t.Logf("%s, which a crash replaces: %v", u.name, err)
		}
	}
	if err := errors.Join(os.RemoveAll(r.base), os.Rename(next, r.base)); err != nil {
		t.Fatal(err)
	}
}

// next names a folder for an image.
func (r *rig) next() string {
	return filepath.Join(filepath.Dir(r.base), fmt.Sprintf("image-%d", r.group))
}
