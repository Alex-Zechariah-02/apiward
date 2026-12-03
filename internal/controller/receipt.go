// Shared receipt construction for committed transitions and idempotent replays.

package controller

import (
	"context"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

const maxGenerationHistory = 256

var policyTransitionKinds = []string{
	store.KindGenesis,
	store.KindRecovery,
	store.KindPublish,
	store.KindActivate,
	store.KindConfirm,
	store.KindRollback,
	store.KindTimeout,
	store.KindCreate,
	store.KindRevoke,
	store.KindExpire,
}

// generationRing remembers the generation ID published by recent transitions so
// in-process replays match the first answer. Guarded by Controller.mu.
type generationRing struct {
	order [maxGenerationHistory]string
	next  int
	byID  map[string]string
}

func (r *generationRing) record(transitionID, generationID string) {
	if transitionID == "" || generationID == "" {
		return
	}
	if r.byID == nil {
		r.byID = make(map[string]string)
	}
	if _, exists := r.byID[transitionID]; exists {
		r.byID[transitionID] = generationID
		return
	}
	if old := r.order[r.next]; old != "" {
		delete(r.byID, old)
	}
	r.order[r.next] = transitionID
	r.next = (r.next + 1) % len(r.order)
	r.byID[transitionID] = generationID
}

func (r *generationRing) lookup(transitionID string) (string, bool) {
	id, ok := r.byID[transitionID]
	return id, ok
}

// committedReceipt builds the receipt for a committed transition from its
// stored facts and optional generation, shared by first answers and replays so
// both return the exact same fields.
func committedReceipt(t store.TransitionRecord, activation *store.ActivationRecord, override *store.Override, generation string) Outcome {
	result := Outcome{
		Transition: t.ID,
		Outcome:    store.OutcomeCommitted,
		Revision:   t.Revision,
		Generation: generation,
		Candidate:  t.Candidate,
	}
	if activation != nil {
		result.Provisional = activation.Revision
		result.RollbackTarget = activation.RollbackTarget
		if activation.Resolution == t.ID {
			result.Disposition = activation.Disposition
		} else {
			result.Deadline = activation.Deadline.UTC()
		}
	}
	if override != nil {
		result.Override = override.ID
		result.Target = override.Target
		result.Expires = override.ExpiresAt
		if result.Revision == 0 {
			result.Revision = override.Base
		}
		if override.Resolution == t.ID {
			result.Disposition = override.Status
		}
	}
	return result
}

// replayGeneration returns the generation published by previous when it is
// known: from memory for in-process replays, or from the live generation after
// a restart when previous is still the newest committed policy transition.
func (c *Controller) replayGeneration(ctx context.Context, previous store.TransitionRecord) (string, error) {
	if gen, ok := c.generations.lookup(previous.ID); ok {
		return gen, nil
	}
	if !slices.Contains(policyTransitionKinds, previous.Kind) {
		return "", nil
	}
	g := c.current.Load()
	if g == nil {
		return "", nil
	}
	latest, err := c.store.History(ctx, store.HistoryFilter{
		NewestFirst: true,
		Outcome:     store.OutcomeCommitted,
		Kinds:       policyTransitionKinds,
	}, 0, 1)
	if err != nil {
		return "", err
	}
	if len(latest) == 1 && latest[0].ID == previous.ID {
		return g.ID(), nil
	}
	return "", nil
}
