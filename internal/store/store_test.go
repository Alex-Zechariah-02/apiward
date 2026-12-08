// Store reads and writes: Load reads one consistent state while revisions
// are committed, unused candidates are bounded, a snapshot stops when its
// context ends, a payload that cannot be digested is an error, and an
// administrator name is checked on read as on write, and a refusal keeps
// the field it named.

package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func open(t *testing.T) *store.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gateway.db")
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// Each commit makes a new confirmed revision and prunes the one before, so a
// Load that read the base and the document in separate statements would
// meet a base whose document is already gone.
func TestLoadConsistent(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	document := []byte(`{"schema_version":4,"profile":"core"}`)
	var wg sync.WaitGroup
	var loads atomic.Int64
	done := make(chan struct{})
	failures := make(chan error, 1)
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
			}
			if _, err := st.Load(ctx); err != nil {
				select {
				case failures <- err:
				default:
				}
				return
			}
			loads.Add(1)
		}
	})
	// Registered after open's Close, so it runs first: a Fatal below
	// still stops the reader before the store closes.
	stop := sync.OnceFunc(func() {
		close(done)
		wg.Wait()
	})
	t.Cleanup(stop)
	parent := int64(1)
	for i := range 300 {
		id := fmt.Sprintf("test:publish:%d", i)
		revision, err := st.CommitRevision(ctx, store.TransitionRecord{ID: id, Kind: "publish", Actor: "test", Target: "policy", Digest: "d"},
			store.RevisionChange{Parent: parent, Origin: "publish", Document: document, Actor: "test", Mode: store.ModeNormal, Keep: 1}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := st.MarkAudited(ctx, id, time.Now()); err != nil {
			t.Fatal(err)
		}
		parent = revision
	}
	stop()
	select {
	case err := <-failures:
		t.Fatalf("Load during commits: %v", err)
	default:
	}
	if loads.Load() == 0 {
		t.Fatal("no Load ran beside the commits")
	}
}

// A stored refusal keeps its field for the retry's answer; a committed
// transition can hold none.
func TestRefusalKeepsItsField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	refused := store.TransitionRecord{ID: "admin:alice:refused-key", Kind: "candidate.create", Actor: "alice", Target: "candidate", Digest: "d", Reason: "SCHEMA_INVALID", Field: "operations[2].rate"}
	if err := st.RecordRejection(ctx, refused, time.Now()); err != nil {
		t.Fatal(err)
	}
	plain := store.TransitionRecord{ID: "admin:alice:plain-key", Kind: "candidate.create", Actor: "alice", Target: "candidate", Digest: "d", Reason: "STALE"}
	if err := st.RecordRejection(ctx, plain, time.Now()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{refused.ID: refused.Field, plain.ID: ""} {
		if got, found, err := st.Transition(ctx, id); err != nil || !found || got.Field != want {
			t.Errorf("%s: field %q (found %t, %v), want %q", id, got.Field, found, err, want)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, field, committed_at) VALUES ('committed-with-field', 'k', 'a', 't', 'd', 'committed', '', 'x', 1)"); err == nil {
		t.Fatal("the schema let a committed transition hold a field")
	}
}

// An administrator name the store holds is checked on read as on write: a
// row whose name IsAdminName refuses is an error, never an administrator.
func TestAdministratorNameCheckedOnRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{Administrator: "alice"})
	db, err := sql.Open("sqlite", store.DatabaseURI(path))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE administrator SET name = 'bad name' WHERE name = 'alice'"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if a, found, err := st.Administrator(context.Background(), "bad name"); err == nil {
		t.Fatalf("read an administrator with an invalid name: %+v found %t", a, found)
	}
	if list, err := st.Administrators(context.Background()); err == nil {
		t.Fatalf("listed administrators with an invalid name: %+v", list)
	}
}

// Staging past MaxUnused deletes the oldest unused candidates whose records
// are audited; one whose record is not yet audited is kept.
func TestUnusedCandidatesBounded(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	document := []byte(`{"schema_version":4,"profile":"core"}`)
	stage := func(i int, audited bool) int64 {
		id := fmt.Sprintf("test:stage:%d", i)
		candidate, err := st.CommitCandidate(ctx, store.TransitionRecord{ID: id, Kind: "candidate.create", Actor: "test", Target: "candidate", Digest: "d"},
			store.CandidateRecord{Parent: 1, Document: document, Checksum: store.DocumentChecksum(document), Actor: "test"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if audited {
			if err := st.MarkAudited(ctx, id, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		return candidate
	}
	unaudited := stage(0, false)
	var ids []int64
	for i := 1; i <= store.MaxUnused+10; i++ {
		ids = append(ids, stage(i, true))
	}
	list, err := st.Candidates(ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != store.MaxUnused+1 {
		t.Fatalf("%d candidates kept, want %d unused and the unaudited one", len(list), store.MaxUnused)
	}
	kept := map[int64]bool{}
	for _, c := range list {
		kept[c.ID] = true
	}
	if !kept[unaudited] || !kept[ids[len(ids)-1]] || kept[ids[0]] || kept[ids[9]] || !kept[ids[10]] {
		t.Fatalf("wrong candidates kept: %v", kept)
	}
	if _, found, err := st.Transition(ctx, "test:stage:1"); err != nil || found {
		t.Fatalf("the staging record of a deleted candidate: found %v, %v", found, err)
	}
}

// A cancelled context stops a snapshot before it writes anything.
func TestSnapshotCancelled(t *testing.T) {
	st := open(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "copy.db")
	if err := st.Snapshot(ctx, path); err == nil {
		t.Fatal("snapshot with a cancelled context succeeded")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled snapshot left the destination file: %v", err)
	}
	if err := st.Snapshot(context.Background(), path); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
}

func TestDigestError(t *testing.T) {
	if _, err := store.Digest("kind", "target", sql.NullInt64{}, func() {}); err == nil {
		t.Fatal("a payload JSON cannot encode was digested")
	}
}

// Control changes past the kept number delete the oldest control
// transitions with their answers once their audit records are written.
func TestPruneControls(t *testing.T) {
	st := open(t)
	ctx := context.Background()
	start := time.Now()
	const keep, changes = 3, 10
	for i := range changes {
		id := fmt.Sprintf("test:block:%d", i)
		at := start.Add(time.Duration(i) * time.Second)
		if err := st.CommitControl(ctx, store.TransitionRecord{ID: id, Kind: "account.block", Actor: "test", Target: "t", Digest: "d"}, []byte(`{}`), nil, at); err != nil {
			t.Fatal(err)
		}
		if err := st.MarkAudited(ctx, id, at); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PruneControls(ctx, keep); err != nil {
		t.Fatal(err)
	}
	for i := range changes {
		_, err := st.ControlResult(ctx, fmt.Sprintf("test:block:%d", i))
		if kept := i >= changes-keep; kept != (err == nil) || !kept && !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("change %d: kept %v, read error %v", i, kept, err)
		}
	}
}
