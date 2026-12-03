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

// changedReads runs change once, right after the first Load it serves.
type changedReads struct {
	store.Reads
	change func()
	once   sync.Once
}

func (r *changedReads) Load(ctx context.Context) (store.Authority, error) {
	a, err := r.Reads.Load(ctx)
	r.once.Do(r.change)
	return a, err
}

func TestOverridesAnswerReadsOneState(t *testing.T) {
	t.Parallel()
	c := openController(t)
	s := testServer(c)
	record := store.TransitionRecord{ID: "rule", Kind: store.KindCreate, Actor: "admin", Target: "override", Expected: sql.NullInt64{Int64: 1, Valid: true}, Digest: "rule"}
	rule := controller.OverrideRequest{Type: store.OverrideException, Control: store.ControlPermit, Operation: "write-a", Role: new("READER"), ExpiresInSeconds: 60}
	s.store = &changedReads{Reads: s.store, change: func() {
		if outcome, status := c.CreateOverride(t.Context(), record, rule); status != http.StatusOK {
			t.Errorf("temporary rule: %d %+v", status, outcome)
		}
	}}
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
	if !slices.Equal(ids, answer.GenerationOverrides) {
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
	s.store = &changedReads{Reads: s.store, change: func() {
		if outcome, status := c.Resolve(t.Context(), rollback, before.Provisional, store.DispositionRolledBack); status != http.StatusOK {
			t.Errorf("rollback: %d %+v", status, outcome)
		}
	}}
	reply := httptest.NewRecorder()
	s.handleProvisional(reply, httptest.NewRequest(http.MethodGet, "/admin/provisional", nil), caller{})
	if reply.Code == http.StatusNotFound {
		return
	}
	var answer struct {
		Activation struct {
			Disposition string `json:"disposition"`
		} `json:"activation"`
	}
	if reply.Code != http.StatusOK || json.Unmarshal(reply.Body.Bytes(), &answer) != nil {
		t.Fatalf("provisional: %d %s", reply.Code, reply.Body)
	}
	if answer.Activation.Disposition != "" {
		t.Fatalf("an active provisional base answered with disposition %q", answer.Activation.Disposition)
	}
}
