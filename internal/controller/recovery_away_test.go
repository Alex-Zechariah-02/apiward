// Restarts while the archive folder that may hold an outcome record is away.

package controller

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// An outcome recorded in an archived file but not yet settled is not recorded
// again while the archive is away: the start serves, the transition stays
// pending, and the first start with the archive back settles it. So does one that
// was never recorded: its time, which a clock set back leaves ahead of the
// log's, does not prove that no file away holds it.
func TestRestartWhileArchiveIsAway(t *testing.T) {
	t.Parallel()
	for name, listable := range map[string]bool{"unlisted": false, "empty mount point": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			cfg := e.controllerConfig()
			c := e.own(cfg)
			now := time.Now()
			archived := store.TransitionRecord{ID: "archived", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "archived", Reason: reasonStale}
			if err := c.store.RecordRejection(t.Context(), archived, now); err != nil {
				t.Fatal(err)
			}
			if err := c.audit.Commit(t.Context(), rejectionEvent(archived)); err != nil {
				t.Fatal(err)
			}
			stopController(t, c)
			archive := filepath.Join(e.dir, "archive")
			cfg.AuditStorage.Archive = archive
			packOutcomeLog(t, cfg, now)
			// The next active file starts with the marker that names the archived one.
			log := audit.OpenAudit(cfg.AuditLog, audit.Settings{MaxBytes: audit.DefaultAuditBytes, MaxFiles: audit.DefaultAuditFiles, Append: true, Storage: cfg.AuditStorage})
			if err := log.Commit(t.Context(), audit.Event{Kind: "gateway.started"}); err != nil {
				t.Fatal(err)
			}
			if err := log.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			unrecorded := archived
			unrecorded.ID = "unrecorded"
			db, err := store.OpenStore(t.Context(), e.database)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.RecordRejection(t.Context(), unrecorded, time.Now().Add(time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			aside := archive + "-aside"
			if err := os.Rename(archive, aside); err != nil {
				t.Fatal(err)
			}
			if listable {
				err = os.Mkdir(archive, 0o700)
			} else {
				err = os.WriteFile(archive, nil, 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}

			away := e.own(cfg)
			if away.State() != store.ModeNormal || away.Current() == nil {
				t.Fatalf("state %q while the archive is away, want a served policy", away.State())
			}
			for _, id := range []string{archived.ID, unrecorded.ID} {
				if record, found, err := away.store.Transition(t.Context(), id); err != nil || !found || record.Audited {
					t.Errorf("the outcome %s: %+v, found %t, %v; want it pending", id, record, found, err)
				}
			}
			stopController(t, away)

			// Files that rotate now stay in the log folder, so a later start knows as little.
			busy := audit.OpenAudit(cfg.AuditLog, audit.Settings{MaxBytes: 4 << 10, MaxFiles: 64, Append: true, Storage: cfg.AuditStorage})
			for packed := 0; packed == 0; {
				if err := busy.Commit(t.Context(), audit.Event{Kind: audit.RequestAdmitted}); err != nil {
					t.Fatal(err)
				}
				files, err := filepath.Glob(filepath.Join(filepath.Dir(cfg.AuditLog), "*"+securitylog.PackedSuffix))
				if err != nil {
					t.Fatal(err)
				}
				packed = len(files)
			}
			if err := busy.Close(t.Context()); err != nil {
				t.Fatal(err)
			}
			second := e.own(cfg)
			if record, found, err := second.store.Transition(t.Context(), archived.ID); err != nil || !found || record.Audited {
				t.Errorf("the archived outcome at the second start: %+v, found %t, %v; want it pending", record, found, err)
			}
			stopController(t, second)

			// This also proves that the empty mount point took no file.
			if err := os.Remove(archive); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(aside, archive); err != nil {
				t.Fatal(err)
			}
			back := e.own(cfg)
			assertAudited(t, back, archived.ID, store.OutcomeRejected)
			assertAudited(t, back, unrecorded.ID, store.OutcomeRejected)
			stopController(t, back)
			for _, id := range []string{archived.ID, unrecorded.ID} {
				if got := eventsFor(t, cfg, id, audit.TransitionRejected); len(got) != 1 {
					t.Errorf("rejections of %s: %d, want 1", id, len(got))
				}
			}
		})
	}
}
