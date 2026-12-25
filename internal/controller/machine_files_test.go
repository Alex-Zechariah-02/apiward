// What the state machine tests do to a deployment's files and its database
// connection: the image a crash leaves, a recorded time ahead of the clock,
// and writes that fail.

package controller

import (
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// arm turns the build's fault point on or off.
func (r *rig) arm(on bool) error {
	if r.armed == "" {
		return nil
	}
	if on {
		return os.WriteFile(r.armed, nil, 0o600)
	}
	if err := os.Remove(r.armed); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// regress moves the stopped deployment's recorded time.
func (r *rig) regress(t *rapid.T, back time.Duration) {
	db, err := sql.Open("sqlite", store.DatabaseURI(filepath.Join(r.dir, "gateway.db")))
	if err != nil {
		t.Fatal(err)
	}
	ahead := time.Now().Add(back)
	_, err = db.Exec("UPDATE deployment SET high_water = max(high_water, ?)", ahead.UnixMilli())
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	r.trusted = ahead.Add(-store.ClockTolerance)
	if ahead.After(r.high) {
		r.high = ahead
	}
}

// image copies the running deployment's files, as a crash would leave them.
func (r *rig) image(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(r.dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasSuffix(entry.Name(), ".lock") {
			continue
		}
		if err := copyFile(filepath.Join(r.dir, entry.Name()), filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(from, to string) (err error) {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// errArmed ends the store's transaction after the statement ran.
var errArmed = errors.New("fault set")

// set puts the database connection in the state of f. The statement runs on
// the store's own connection, because the open database admits no other.
func (r *rig) set(t *rapid.T, f trouble) {
	statement := map[trouble]string{
		healthy:     "PRAGMA max_page_count = 1000000; DROP TRIGGER IF EXISTS temp.broken",
		refused:     "CREATE TEMP TRIGGER broken BEFORE INSERT ON main.\"transition\" BEGIN SELECT RAISE(ABORT, 'refused write'); END",
		unreceipted: "CREATE TEMP TRIGGER broken BEFORE UPDATE OF audited_at ON main.\"transition\" BEGIN SELECT RAISE(ABORT, 'refused receipt'); END",
		unpublished: "CREATE TEMP TRIGGER broken BEFORE UPDATE OF published_at ON main.\"transition\" BEGIN SELECT RAISE(ABORT, 'refused receipt'); END",
		full:        "PRAGMA max_page_count = 1",
	}[f]
	if err := r.arm(f == logless); err != nil {
		t.Fatal(err)
	}
	if f == logless {
		r.fault, r.lossy = f, true
		return
	}
	r.c.mu.Lock()
	defer r.c.mu.Unlock()
	var failed error
	err := r.c.store.CommitControl(r.ctx, store.TransitionRecord{}, nil, func(tx *sql.Tx) error {
		_, failed = tx.Exec("COMMIT; " + statement)
		return errArmed
	}, time.Now())
	if failed != nil || !errors.Is(err, errArmed) {
		t.Fatalf("setting fault %q: %v, %v", f, failed, err)
	}
	r.fault = f
}
