// Pruning and migration on a host whose temporary folder takes no files, as
// in the container image. A child process runs each case: SQLite reads its
// folder from the environment.

package store_test

import (
	"bytes"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"golang.org/x/sys/unix"
)

const temporaryCase = "APIWARD_TEST_TEMPORARY"

func TestNoTemporaryFolder(t *testing.T) {
	t.Parallel()
	cases := map[string]func(*testing.T, string){"prune": pruneWithoutFolder, "migrate": migrateWithoutFolder}
	if name := os.Getenv(temporaryCase); name != "" {
		loseFolder(t)
		folder := filepath.Join(t.TempDir(), "gateway's")
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		cases[name](t, filepath.Join(folder, "gateway.db"))
		return
	}
	for name := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNoTemporaryFolder$", "-test.count=1", "-test.v")
			child.Dir = t.TempDir()
			child.Env = append(os.Environ(), temporaryCase+"="+name, "SQLITE_TMPDIR=/proc/self/cwd")
			out, err := child.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte("--- PASS: TestNoTemporaryFolder")) {
				t.Fatalf("%s without a temporary folder: %v\n%s", name, err, out)
			}
		})
	}
}

// loseFolder removes the working folder, which SQLite then still accepts as
// its temporary folder but cannot create a file in, and proves that with a
// plain connection.
func loseFolder(t *testing.T) {
	t.Helper()
	refuseUnnamed(t)
	folder, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(folder); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", store.DatabaseURI(filepath.Join(t.TempDir(), "plain.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE filler (data BLOB); INSERT INTO filler VALUES (zeroblob(8000000))"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "VACUUM"); err == nil {
		t.Fatal("a plain VACUUM found a temporary folder, so this process proves nothing")
	}
}

// refuseUnnamed makes every open of an unnamed temporary file (O_TMPFILE) fail
// in this process, since the kernel permits one even in a removed folder.
func refuseUnnamed(t *testing.T) {
	t.Helper()
	const number, flags = 0, 24 // offsets of the call number and the second argument in struct seccomp_data
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: number},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: unix.SYS_OPEN},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: flags},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: unix.O_TMPFILE &^ unix.O_DIRECTORY},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EOPNOTSUPP)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// Both calls need the same thread; the second covers all threads.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&program))); errno != 0 {
		t.Fatal(errno)
	}
}

func pruneWithoutFolder(t *testing.T, path string) {
	now := time.Now()
	st, err := store.CreateStore(t.Context(), path, strings.Repeat("a", 32),
		store.Enrolment{Name: "root", Secret: strings.Repeat("b", 64), Permissions: store.PermAll, ExpiresAt: now.Add(time.Hour)},
		historyChange("install", "operator.install"), now)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const last = 50 // one commit prunes no more
	var revision int64
	for i := 1; i <= last; i++ {
		keep := last
		if i == last {
			keep = 1
		}
		id := fmt.Sprintf("publish:%d", i)
		at := now.Add(time.Duration(i) * time.Second)
		revision, err = st.CommitRevision(t.Context(), historyChange(id, "publish"), store.RevisionChange{
			Parent: revision, Origin: "publish", Document: bytes.Repeat([]byte("a"), 4000), Actor: "tester", Mode: store.ModeNormal, Keep: keep,
		}, at)
		if err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
		if err := st.MarkAudited(t.Context(), id, at); err != nil {
			t.Fatal(err)
		}
	}
	kept, err := st.Revisions(t.Context(), 0, last)
	if err != nil || len(kept) != 1 || kept[0].ID != revision {
		t.Fatalf("kept revisions = %+v, %v; want only %d", kept, err, revision)
	}
}

func migrateWithoutFolder(t *testing.T, path string) {
	const rows, size = 640, 64_000 // 40 MB
	if err := store.CreatePrivate(path); err != nil {
		t.Fatal(err)
	}
	db, err := store.Connect(t.Context(), path, store.JournalWAL)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := store.ApplyMigrations(t.Context(), tx, 0, store.DatabaseVersion-1); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO revision (id, origin, document, checksum, actor, created_at) SELECT i, 'publish', zeroblob(?), ?, 'tester', 1 FROM n`,
		rows, size, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	st, from, err := store.OpenForMigration(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	before := peakMemory(t)
	if err := st.Migrate(t.Context(), from, historyChange("migrate", "operator.migrate"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if grown := peakMemory(t) - before; grown > rows*size/2 {
		t.Errorf("migrating %d bytes raised the peak memory by %d bytes; the copy belongs on disk", rows*size, grown)
	}
}

// peakMemory reads the largest resident size of this process so far.
func peakMemory(t *testing.T) int {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(status), "VmHWM:")
	var kilobytes int
	if _, err := fmt.Sscan(rest, &kilobytes); !found || err != nil {
		t.Fatalf("no peak memory in the process status: %v", err)
	}
	return kilobytes << 10
}
