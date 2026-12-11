// Base establishment refusals and module-bearing activation lifecycles.

package controller

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// A stored draft whose document no longer matches its checksum is refused
// by genesis as damaged, as activation refuses it, not as a stale checksum.
func TestGenesisRefusesCorruptStoredDocument(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	document := mustJSON(storetest.Protected())
	db, openErr := sql.Open("sqlite", store.DatabaseURI(e.database)+"?_pragma=foreign_keys(ON)")
	_, modeErr := db.Exec(`UPDATE deployment SET mode = ?`, store.ModeBootstrap)
	_, baseErr := db.Exec(`UPDATE base SET confirmed = NULL`)
	_, stageErr := db.Exec(`INSERT INTO candidate (id, document, checksum, deny_all, status, actor, created_at) VALUES (1, ?, ?, 0, 'validated', 'admin', ?)`, []byte(document), store.DocumentChecksum(document), time.Now().UnixMilli())
	_, corruptErr := db.Exec(`UPDATE candidate SET document = ? WHERE id = 1`, []byte("corrupted"))
	if err := errors.Join(openErr, modeErr, baseErr, stageErr, corruptErr, db.Close()); err != nil {
		t.Fatal(err)
	}
	result, status := e.own(e.controllerConfig()).EstablishBase(t.Context(), GenesisBase, "admin", 1, store.DocumentChecksum(document))
	if status != http.StatusConflict || result.Reason != reasonCandidateIntegrity {
		t.Fatalf("genesis returned %d %+v", status, result)
	}
}

// The configured modules must compile every stored revision: confirmation,
// rollback and startup recovery all read it back.
func TestConfiguredModulesResolve(t *testing.T) {
	registry, err := module.NewRegistry(passingModule{})
	if err != nil {
		t.Fatal(err)
	}
	withModule := func(p policy.Policy, setting string) policy.Policy {
		p.Operations[0].Modules = map[string]json.RawMessage{"passing": mustJSON(setting)}
		return p
	}

	t.Run("confirmation and rollback", func(t *testing.T) {
		e := newEnv(t)
		base := withModule(storetest.Protected(), "base")
		storetest.Seed(t, e.database, base, storetest.Options{})
		cfg := e.controllerConfig()
		cfg.Modules = registry
		c := e.own(cfg)
		ctx := t.Context()
		record := func(id, kind, target string, expected int64) store.TransitionRecord {
			return store.TransitionRecord{
				ID: id, Kind: kind, Actor: "admin", Target: target,
				Expected: sql.NullInt64{Int64: expected, Valid: true}, Digest: id,
			}
		}
		stage := func(id string, expected int64, p policy.Policy) (int64, string) {
			document, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			staged, status := c.StageCandidate(ctx, record(id, "candidate.create", "candidate", expected), document)
			if status != http.StatusOK {
				t.Fatalf("stage %s: %d %+v", id, status, staged)
			}
			stored, found, err := c.store.Candidate(ctx, staged.Candidate)
			if err != nil || !found {
				t.Fatalf("candidate %d: found %v, %v", staged.Candidate, found, err)
			}
			return staged.Candidate, stored.Checksum
		}

		first := withModule(storetest.Protected(), "first")
		candidate, checksum := stage("modules-stage-confirm", 1, first)
		activation := record("modules-activate-confirm", store.KindActivate, "candidate", 1)
		activated, status := c.Activate(ctx, activation, candidate, checksum, 300)
		if status != http.StatusOK {
			t.Fatalf("activation: %d %+v", status, activated)
		}
		confirmation := record("modules-confirm", store.KindConfirm, "revision", 1)
		confirmed, status := c.Resolve(ctx, confirmation, activated.Revision, store.DispositionConfirmed)
		if status != http.StatusOK {
			t.Fatalf("confirmation: %d %+v", status, confirmed)
		}
		if got := c.Admission(); got != AdmissionReady {
			t.Fatalf("admission after confirmation %q, want %q", got, AdmissionReady)
		}

		second := withModule(storetest.Protected(), "second")
		candidate, checksum = stage("modules-stage-rollback", confirmed.Revision, second)
		activation = record("modules-activate-rollback", store.KindActivate, "candidate", confirmed.Revision)
		activated, status = c.Activate(ctx, activation, candidate, checksum, 300)
		if status != http.StatusOK {
			t.Fatalf("second activation: %d %+v", status, activated)
		}
		rollback := record("modules-rollback", store.KindRollback, "revision", confirmed.Revision)
		rolledBack, status := c.Resolve(ctx, rollback, activated.Revision, store.DispositionRolledBack)
		if status != http.StatusOK {
			t.Fatalf("rollback: %d %+v", status, rolledBack)
		}
		if got := c.Admission(); got != AdmissionReady {
			t.Fatalf("admission after rollback %q, want %q", got, AdmissionReady)
		}
	})

	t.Run("startup recovery", func(t *testing.T) {
		e := newEnv(t)
		confirmed := withModule(storetest.Protected(), "confirmed")
		provisional := withModule(storetest.Protected(), "provisional")
		deadline := time.Now().Add(-time.Minute)
		storetest.Seed(t, e.database, confirmed, storetest.Options{Provisional: &provisional, Deadline: deadline})
		cfg := e.controllerConfig()
		cfg.Modules = registry
		restarted := e.own(cfg)
		if got := restarted.State(); got != store.ModeNormal {
			t.Fatalf("state after recovery %q, want %q", got, store.ModeNormal)
		}
		if got := restarted.Admission(); got != AdmissionReady {
			t.Fatalf("admission after recovery %q, want %q", got, AdmissionReady)
		}
	})
}

// Mutating a registry pointer passed to Prepare or read from Settings does
// not alter the controller's module set.
func TestControllerIsolatesRegistry(t *testing.T) {
	custom, err := module.NewRegistry(passingModule{})
	if err != nil {
		t.Fatal(err)
	}
	candidate := storetest.Protected()
	candidate.Operations[0].Modules = map[string]json.RawMessage{"passing": mustJSON("on")}
	document, err := json.Marshal(candidate)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Controller, *module.Registry)
	}{
		{"input registry", func(_ *Controller, input *module.Registry) { *input = *custom }},
		{"settings copy", func(c *Controller, _ *module.Registry) { *c.Settings().Modules = *custom }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
			input := module.Default()
			cfg := e.controllerConfig()
			cfg.Modules = input
			c := e.own(cfg)
			tc.mutate(c, input)
			if got := c.Settings().Modules.Extensions(); len(got) != 0 {
				t.Fatalf("controller modules = %d, want 0", len(got))
			}
			record := store.TransitionRecord{
				ID: "isolate-stage", Kind: "candidate.create", Actor: "admin", Target: "candidate",
				Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "isolate-stage",
			}
			staged, status := c.StageCandidate(t.Context(), record, document)
			if status != http.StatusBadRequest {
				t.Fatalf("stage with mutated registry: %d %+v, want %d", status, staged, http.StatusBadRequest)
			}
		})
	}
}
