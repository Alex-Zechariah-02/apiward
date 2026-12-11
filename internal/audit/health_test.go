// Audit log health state: recovery does not leave conflicting health flags,
// legal and illegal transitions, terminal failure, and concurrent reads.

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// A log that transitions between noSpace and down (for example when a retry
// hits a sync error, or when replacing the active file hits ENOSPC) must
// resume writing as soon as replace() succeeds, without leaving noSpace stuck.
func TestAuditReplaceClearsStuckNoSpace(t *testing.T) {
	t.Parallel()
	newIso := func(t *testing.T) *AuditLog {
		t.Helper()
		iso := &AuditLog{
			boot:     "testboot00000001",
			opener:   os.OpenFile,
			path:     filepath.Join(t.TempDir(), "audit.log"),
			maxBytes: 1 << 20,
			maxFiles: 4,
			queue:    make(chan *auditEntry, AuditQueueSize),
			evictCh:  make(chan *auditEntry, 1),
			done:     make(chan struct{}),
		}
		if _, err := iso.open(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if iso.file != nil {
				_ = iso.file.Close()
			}
		})
		return iso
	}

	t.Run("noSpace_then_down_then_replace", func(t *testing.T) {
		iso := newIso(t)
		if err := iso.enterNoSpace(errors.New("enospc")); !errors.Is(err, errNoSpace) {
			t.Fatalf("enterNoSpace: %v, want %v", err, errNoSpace)
		}
		if !iso.Failed() {
			t.Fatal("expected log to be failed after enterNoSpace")
		}
		// replaced is unset, so failWrite drives replace() itself.
		if err := iso.failWrite(errors.New("eio"), "sync_failed"); !errors.Is(err, errDown) {
			t.Fatalf("failWrite: %v, want %v", err, errDown)
		}
		if iso.Failed() {
			t.Fatal("log stayed Failed() after failWrite drove replace()")
		}
		// A second failure inside spaceRetry stays down only if replace()
		// recorded when it ran.
		if err := iso.failWrite(errors.New("eio"), "sync_failed"); !errors.Is(err, errDown) {
			t.Fatalf("failWrite: %v, want %v", err, errDown)
		}
		if !iso.Failed() {
			t.Fatal("failWrite inside spaceRetry replaced the file again")
		}
		iso.replace()
		if iso.Failed() {
			t.Fatal("log stayed Failed() after replace() following noSpace -> down")
		}
	})

	t.Run("down_then_noSpace_then_replace", func(t *testing.T) {
		iso := newIso(t)
		if err := iso.failWrite(errors.New("eio"), "sync_failed"); !errors.Is(err, errDown) {
			t.Fatalf("failWrite: %v, want %v", err, errDown)
		}
		if iso.Failed() {
			t.Fatal("log stayed Failed() after failWrite drove replace()")
		}
		// The first failWrite ran replace(); a second inside spaceRetry
		// stays down.
		if err := iso.failWrite(errors.New("eio"), "sync_failed"); !errors.Is(err, errDown) {
			t.Fatalf("failWrite: %v, want %v", err, errDown)
		}
		if err := iso.reopen(); err != nil {
			t.Fatal(err)
		}
		if err := iso.enterNoSpace(errors.New("enospc")); !errors.Is(err, errNoSpace) {
			t.Fatalf("enterNoSpace: %v, want %v", err, errNoSpace)
		}
		if iso.currentHealth() != healthNoSpace {
			t.Fatal("replacement did not enter no-space")
		}
		iso.retrySpace()
		if iso.Failed() {
			t.Fatal("log stayed unavailable after space returned for its replacement")
		}
	})
}

// Every state move in the audit health table is accepted and updates health,
// every disallowed move and stale expected state is refused, healthFailed is
// terminal, and concurrent readers observe only valid health states.
func TestAuditHealthTransitions(t *testing.T) {
	t.Parallel()
	allStates := []logHealth{healthWriting, healthFull, healthDown, healthNoSpace, healthFailed}
	allowed := map[[2]logHealth]bool{
		{healthWriting, healthFull}:    true,
		{healthWriting, healthDown}:    true,
		{healthWriting, healthNoSpace}: true,
		{healthWriting, healthFailed}:  true,
		{healthFull, healthWriting}:    true,
		{healthFull, healthDown}:       true,
		{healthFull, healthNoSpace}:    true,
		{healthFull, healthFailed}:     true,
		{healthNoSpace, healthWriting}: true,
		{healthNoSpace, healthDown}:    true,
		{healthNoSpace, healthFailed}:  true,
		{healthDown, healthWriting}:    true,
		{healthDown, healthNoSpace}:    true,
		{healthDown, healthFailed}:     true,
	}

	for _, from := range allStates {
		for _, to := range allStates {
			a := &AuditLog{}
			a.health.Store(int32(from))
			want := allowed[[2]logHealth{from, to}]
			got := a.moveHealth(from, to)
			if got != want {
				t.Errorf("moveHealth(%d, %d) = %v, want %v", from, to, got, want)
			}
			wantAfter := from
			if want {
				wantAfter = to
			}
			if after := a.currentHealth(); after != wantAfter {
				t.Errorf("after moveHealth(%d, %d): state %d, want %d", from, to, after, wantAfter)
			}
		}
	}

	// Wrong expected state is refused even for a legal edge.
	a := &AuditLog{}
	if a.moveHealth(healthDown, healthWriting) || a.currentHealth() != healthWriting {
		t.Fatalf("wrong expected state succeeded: health=%d", a.currentHealth())
	}
	// Unknown state refuses every transition.
	a.health.Store(99)
	if a.moveHealth(logHealth(99), healthWriting) {
		t.Fatal("unknown state transitioned to healthWriting")
	}

	// failHealth transitions every non-failed state to terminal healthFailed
	// once and returns false once already failed.
	for _, from := range allStates {
		a := &AuditLog{}
		a.health.Store(int32(from))
		want := from != healthFailed
		if got := a.failHealth(); got != want || a.currentHealth() != healthFailed {
			t.Errorf("from %d: failHealth() = %v (want %v), after=%d", from, got, want, a.currentHealth())
		}
		if a.failHealth() {
			t.Errorf("from %d: second failHealth() succeeded", from)
		}
	}

	// Failed() holds for every state except healthWriting.
	for _, s := range allStates {
		a.health.Store(int32(s))
		if got, want := a.Failed(), s != healthWriting; got != want {
			t.Errorf("state %d: Failed() = %v, want %v", s, got, want)
		}
	}

	// Concurrent transitions, terminal failHealth and Failed() reads stay
	// race-free and valid.
	a = &AuditLog{}
	var wg sync.WaitGroup
	var stop atomic.Bool
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				s := a.currentHealth()
				_ = a.Failed()
				if s < healthWriting || s > healthFailed {
					t.Errorf("invalid health state %d", s)
					return
				}
			}
		})
	}
	for range 2000 {
		a.moveHealth(healthWriting, healthFull)
		a.moveHealth(healthFull, healthNoSpace)
		a.moveHealth(healthNoSpace, healthDown)
		a.moveHealth(healthDown, healthWriting)
	}
	if !a.failHealth() || a.currentHealth() != healthFailed {
		t.Fatalf("final failHealth failed: state=%d", a.currentHealth())
	}
	stop.Store(true)
	wg.Wait()
}

// underPressure evicts one file on the live disk per unseen space failure only
// while health is healthNoSpace or healthDown, including when no archive
// folder is configured (r.dir == "").
func TestUnderPressureEvictsOnSpaceFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := &AuditLog{}
	r := &archiver{live: dir, log: log}
	files := []RotatedFile{{Name: "audit-2026-01-01T00-00-00.000.log", Dir: dir, Bytes: 1}}

	// Healthy log with no space failures never triggers space-failure eviction.
	if at := r.underPressure(files, 0).at; at != -1 {
		t.Fatalf("healthy log with 0 spaceFails: picked %d, want -1", at)
	}
	// Healthy log even with an unseen spaceFail does not evict once writing resumed.
	log.spaceFails.Store(1)
	if at := r.underPressure(files, 0).at; at != -1 {
		t.Fatalf("healthy log with stale spaceFails: picked %d, want -1", at)
	}
	// healthNoSpace with r.dir == "" evicts once per unseen spaceFail.
	log.health.Store(int32(healthNoSpace))
	first := r.underPressure(files, 0)
	if first.at != 0 || first.seen != 1 {
		t.Fatalf("healthNoSpace with unseen spaceFail and no archive: picked %+v", first)
	}
	if at := r.underPressure(files, first.seen).at; at != -1 {
		t.Fatalf("healthNoSpace with already-seen spaceFail: picked %d, want -1", at)
	}
	// healthDown with a new spaceFail (replace() hit ENOSPC) evicts once.
	log.health.Store(int32(healthDown))
	if at := r.underPressure(files, first.seen).at; at != -1 {
		t.Fatalf("healthDown with seen spaceFail: picked %d, want -1", at)
	}
	log.spaceFails.Store(2)
	second := r.underPressure(files, first.seen)
	if second.at != 0 || second.seen != 2 {
		t.Fatalf("healthDown with unseen spaceFail and no archive: picked %+v", second)
	}
	if at := r.underPressure(files, second.seen).at; at != -1 {
		t.Fatalf("healthDown after spaceFail seen: picked %d, want -1", at)
	}
}

func TestFailedEvictionLeavesPressurePending(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	log := &AuditLog{path: filepath.Join(dir, "audit.log"), opener: os.OpenFile, maxBytes: 1 << 20, maxFiles: 4}
	if _, err := log.open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := log.file.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := log.enterNoSpace(syscall.ENOSPC); !errors.Is(err, errNoSpace) {
		t.Fatalf("enterNoSpace: %v, want %v", err, errNoSpace)
	}

	name := "audit-2026-01-01T00-00-00.000.log.gz"
	if err := os.WriteFile(filepath.Join(dir, name), []byte("invalid archive metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := RotatedFiles(log.path, "")
	if err != nil || len(files) != 1 || !files[0].Packed {
		t.Fatalf("rotated files %v, error %v", files, err)
	}
	archiver := &archiver{live: dir, log: log, ctx: t.Context()}
	archiver.trim()
	if _, err := os.Stat(files[0].Path()); err != nil {
		t.Fatalf("failed eviction removed its file: %v", err)
	}
	if selected := archiver.underPressure(files, archiver.spaceSeen).at; selected != 0 {
		t.Fatalf("failed eviction left selection %d, want the pending file", selected)
	}
}

func BenchmarkAuditHealth(b *testing.B) {
	path := filepath.Join(b.TempDir(), "audit.log")
	a := OpenAudit(path, Settings{MaxBytes: 1 << 20, MaxFiles: 4})
	defer func() {
		if err := a.Close(context.Background()); err != nil {
			b.Error(err)
		}
	}()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if a.Failed() {
			b.Fatal("healthy audit log read Failed()")
		}
	}
}
