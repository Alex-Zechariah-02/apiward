// The overrides and provisional answers each read one consistent state,
// even when a change commits between the reads the old handlers made.

package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// changedReads runs change once, right after the first read of the authority
// it serves, and records in ran that it did.
type changedReads struct {
	store.Reads
	change func()
	once   sync.Once
	ran    bool
}

func (r *changedReads) apply() {
	r.once.Do(func() {
		r.ran = true
		r.change()
	})
}

func (r *changedReads) Load(ctx context.Context) (store.Authority, error) {
	a, err := r.Reads.Load(ctx)
	r.apply()
	return a, err
}

func (r *changedReads) LoadProvisional(ctx context.Context) (store.Authority, store.ActivationRecord, bool, error) {
	a, record, found, err := r.Reads.LoadProvisional(ctx)
	r.apply()
	return a, record, found, err
}

func TestOverridesAnswerReadsOneState(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	record := store.TransitionRecord{ID: "rule", Kind: store.KindCreate, Actor: "admin", Target: "override", Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "rule"}
	rule := controller.OverrideRequest{Type: store.OverrideException, Control: store.ControlPermit, Operation: "write-a", Role: new("READER"), ExpiresInSeconds: 60}
	if outcome, status := c.CreateOverride(t.Context(), record, rule); status != http.StatusOK {
		t.Fatalf("temporary rule: %d %+v", status, outcome)
	}
	// While a generation is served the controller gives it with its state; a
	// second read could see a later one.
	reads := &changedReads{Reads: s.store, change: func() {}}
	s.store = reads
	reply := httptest.NewRecorder()
	s.handleOverrides(reply, httptest.NewRequest(http.MethodGet, "/admin/overrides", nil), caller{})
	var answer struct {
		Overrides []struct {
			ID int64 `json:"id"`
		} `json:"overrides"`
		GenerationOverrides []int64 `json:"generation_overrides"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("overrides: %d %s", reply.Code, reply.Body)
	}
	ids := make([]int64, 0, len(answer.Overrides))
	for _, o := range answer.Overrides {
		ids = append(ids, o.ID)
	}
	if reads.ran {
		t.Error("the answer reads the stored state apart from the generation")
	}
	if len(ids) != 1 || !slices.Equal(ids, answer.GenerationOverrides) {
		t.Fatalf("overrides %v but generation overrides %v in one answer", ids, answer.GenerationOverrides)
	}
}

func TestProvisionalAnswerReadsOneState(t *testing.T) {
	t.Parallel()
	trial := storetest.Protected()
	c := openSeeded(t, storetest.Options{Provisional: &trial, Deadline: time.Now().Add(time.Hour)}, nil)
	s := testServer(c)
	reads := c.Reads()
	if reads == nil {
		t.Fatal("controller has no open store")
	}
	before, err := reads.Load(t.Context())
	if err != nil || before.Provisional == 0 {
		t.Fatalf("seeded trial: provisional %d, error %v", before.Provisional, err)
	}
	rollback := store.TransitionRecord{ID: "rollback", Kind: store.KindRollback, Actor: "admin", Target: "provisional", Expected: sql.NullInt64{Int64: before.Confirmed, Valid: true}, Digest: "rollback"}
	changed := &changedReads{Reads: s.store, change: func() {
		if outcome, status := c.Resolve(t.Context(), rollback, before.Provisional); status != http.StatusOK {
			t.Errorf("rollback: %d %+v", status, outcome)
		}
	}}
	s.store = changed
	reply := httptest.NewRecorder()
	s.handleProvisional(reply, httptest.NewRequest(http.MethodGet, "/admin/provisional", nil), caller{})
	if !changed.ran {
		t.Fatal("the rollback never ran between the reads")
	}
	var answer struct {
		Activation *struct {
			Revision    int64  `json:"revision"`
			Disposition string `json:"disposition"`
		} `json:"activation"`
		Generation string `json:"generation"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("provisional: %d %s", reply.Code, reply.Body)
	}
	if answer.Activation == nil || answer.Activation.Revision != before.Provisional {
		t.Fatalf("the answer does not name the activation of revision %d: %s", before.Provisional, reply.Body)
	}
	if answer.Activation.Disposition != "" {
		t.Fatalf("an active provisional base answered with disposition %q", answer.Activation.Disposition)
	}
	if answer.Generation != "" {
		t.Fatalf("the trial answered with generation %q, served after it ended", answer.Generation)
	}
}
