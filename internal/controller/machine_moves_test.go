// The changes the state machine tests make, each with the answer the model
// expects: drafts and trials here, temporary rules and blocks in
// machine_rules_test.go.

package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// verdict is the expected answer to a change.
type verdict struct {
	status int
	reason string // of a refusal
	// pruned is the reason that also holds once history forgot the subject.
	pruned string
	holder int64  // the rule a refused change conflicts with
	body   string // of a change made, without its generation
	// version is the policy version the change is recorded with; 0 for none.
	version int64
	// unstored marks a refusal that is not kept under the key.
	unstored bool
	apply    func()
}

func refuse(status int, reason string) verdict { return verdict{status: status, reason: reason} }

// move is a change an administrator asks for.
type move struct {
	kind, target string
	expected     int64
	run          func(context.Context, *Controller, store.TransitionRecord) (string, int)
	want         func(id string) verdict
	// withdraws marks a change that stops admission when it cannot complete.
	withdraws bool
}

// answered turns a policy operation's answer into text.
func answered(o Outcome, status int) (string, int) { return string(mustJSON(o)), status }

func number(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: true} }

// near draws mostly right, and otherwise a neighbour or a number not in use.
func near(t *rapid.T, right int64, label string) int64 {
	return right + rapid.SampledFrom([]int64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 50}).Draw(t, label)
}

func (r *rig) stage(t *rapid.T) move {
	v := variant{rapid.Bool().Draw(t, "granted"), rapid.SampledFrom([]int64{lowRate, highRate}).Draw(t, "rate")}
	expected := near(t, r.confirmed, "expected")
	document := mustJSON(v.policy())
	return move{kind: store.KindStage, target: "candidate", expected: expected,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			return answered(c.StageCandidate(ctx, record, document))
		},
		want: func(id string) verdict {
			if expected != r.confirmed {
				return refuse(http.StatusPreconditionFailed, reasonPrecondition)
			}
			next := int64(len(r.drafts) + 1)
			return verdict{status: http.StatusOK, body: string(mustJSON(Outcome{Transition: id, Outcome: store.OutcomeCommitted, Candidate: next})),
				apply: func() { r.drafts = append(r.drafts, draft{v, r.confirmed, store.CandidateValidated}) }}
		}}
}

func (r *rig) withdraw(t *rapid.T) move {
	id := near(t, int64(len(r.drafts)), "draft")
	return move{kind: store.KindWithdraw, target: store.Target(store.TargetCandidate, id),
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			return answered(c.WithdrawCandidate(ctx, record, id))
		},
		want: func(key string) verdict {
			if id < 1 || id > int64(len(r.drafts)) {
				return refuse(http.StatusNotFound, reasonNotFound)
			}
			if r.drafts[id-1].status != store.CandidateValidated {
				return verdict{status: http.StatusConflict, reason: reasonCandidateUnavailable, pruned: reasonNotFound}
			}
			return r.forgotten(id, verdict{status: http.StatusOK, body: string(mustJSON(Outcome{Transition: key, Outcome: store.OutcomeCommitted, Candidate: id})),
				apply: func() { r.drafts[id-1].status = store.CandidateWithdrawn }})
		}}
}

// forgotten adds to v that a draft on a version older than history keeps may
// be gone.
func (r *rig) forgotten(id int64, v verdict) verdict {
	if r.drafts[id-1].parent < r.oldest() {
		v.pruned = reasonNotFound
	}
	return v
}

func (r *rig) activate(t *rapid.T) move {
	id := near(t, int64(len(r.drafts)), "draft")
	expected := near(t, r.confirmed, "expected")
	seconds := rapid.SampledFrom([]int64{1, 30, 60, 60, 3600, 3600, 3600, MaxConfirmSeconds, 0, MaxConfirmSeconds + 1}).Draw(t, "seconds")
	checksum := "stale"
	if id >= 1 && id <= int64(len(r.drafts)) && rapid.IntRange(0, 9).Draw(t, "checksum") > 0 {
		checksum = store.DocumentChecksum(mustJSON(r.drafts[id-1].policy()))
	}
	return move{kind: store.KindActivate, target: store.Target(store.TargetCandidate, id), expected: expected,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			return answered(c.Activate(ctx, record, id, checksum, seconds))
		},
		want: func(key string) verdict {
			switch {
			case r.trial != nil:
				return refuse(http.StatusConflict, reasonProvisionalActive)
			case expected != r.confirmed:
				return refuse(http.StatusPreconditionFailed, reasonPrecondition)
			case seconds < 1 || seconds > 24*60*60:
				return refuse(http.StatusBadRequest, "INVALID_DEADLINE")
			case id < 1 || id > int64(len(r.drafts)):
				return refuse(http.StatusNotFound, reasonNotFound)
			}
			return r.forgotten(id, r.tried(key, id, checksum, time.Duration(seconds)*time.Second))
		}}
}

// tried is the answer to an activation of a draft that history may still hold.
func (r *rig) tried(key string, id int64, checksum string, period time.Duration) verdict {
	d := r.drafts[id-1]
	switch {
	case d.status != store.CandidateValidated:
		return refuse(http.StatusConflict, reasonCandidateUnavailable)
	case d.parent != r.confirmed:
		return refuse(http.StatusConflict, reasonCandidateStale)
	case checksum != store.DocumentChecksum(mustJSON(d.policy())):
		return refuse(http.StatusPreconditionFailed, reasonPrecondition)
	}
	for _, held := range r.governing() {
		if held.moved(r.version(r.confirmed).variant, d.variant) {
			return verdict{status: http.StatusConflict, reason: reasonOverrideConflict, holder: held.id}
		}
	}
	next, now := int64(len(r.versions)+1), r.now()
	deadline := now.Add(period)
	return verdict{status: http.StatusOK, version: next,
		body: string(mustJSON(Outcome{Transition: key, Outcome: store.OutcomeCommitted, Revision: next, Candidate: id, Provisional: next, RollbackTarget: r.confirmed, Deadline: deadline})),
		apply: func() {
			r.versions = append(r.versions, version{d.variant, now})
			r.drafts[id-1].status = store.CandidateEstablished
			r.trial = &trial{next, id, deadline}
		}}
}

// resolve confirms the trial or rolls it back.
func (r *rig) resolve(kind string) func(*rapid.T) move {
	return func(t *rapid.T) move {
		id := near(t, r.active(), "version")
		expected := near(t, r.confirmed, "expected")
		return move{kind: kind, target: store.Target(store.TargetRevision, id), expected: expected, withdraws: kind == store.KindRollback,
			run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
				return answered(c.Resolve(ctx, record, id))
			},
			want: func(key string) verdict {
				if r.trial == nil || r.trial.version != id {
					other := reasonNoProvisional
					if r.trial != nil {
						other = reasonProvisionalMismatch
					}
					if r.ended[id] != "" {
						return verdict{status: http.StatusConflict, reason: reasonAlreadyResolved, pruned: other}
					}
					return refuse(http.StatusConflict, other)
				}
				if expected != r.confirmed {
					return refuse(http.StatusPreconditionFailed, reasonPrecondition)
				}
				over, next := store.DispositionRolledBack, r.confirmed
				if kind == store.KindConfirm {
					over, next = store.DispositionConfirmed, id
				}
				return verdict{status: http.StatusOK, version: next,
					body:  string(mustJSON(Outcome{Transition: key, Outcome: store.OutcomeCommitted, Revision: next, Candidate: r.trial.draft, Provisional: id, RollbackTarget: r.confirmed, Disposition: over})),
					apply: func() { r.ended[id], r.trial, r.confirmed = over, nil, next }}
			}}
	}
}

// maker draws the parameters of one kind of change.
type maker = func(*rapid.T) move

// makers are the changes by name; a name shows in a failure's report.
func (r *rig) makers() map[string]maker {
	return map[string]maker{
		"stage": r.stage, "withdraw": r.withdraw, "activate": r.activate,
		"confirm": r.resolve(store.KindConfirm), "roll back": r.resolve(store.KindRollback),
		"create": r.create, "revoke": r.revoke, "block": r.block, "unblock": r.unblock,
		"block address": r.blockAddress, "unblock address": r.unblockAddress,
	}
}

// trialMoves are the changes to the permanent policy, by their share.
func trialMoves() []string {
	return []string{"stage", "stage", "activate", "activate", "activate", "confirm", "confirm", "roll back", "withdraw"}
}

// ruleMoves are the changes to temporary rules and blocked lists.
func ruleMoves() []string {
	return []string{"create", "create", "create", "revoke", "revoke", "block", "unblock", "block address", "unblock address"}
}

// outcomes maps each kind of change to the record that says it was made.
func outcomes(kind string) string {
	names := map[string]string{store.KindActivate: "cpa.activated", store.KindConfirm: "cpa.confirmed", store.KindRollback: "cpa.rolled_back",
		store.KindCreate: "tpo.created", store.KindRevoke: "tpo.revoked", store.KindStage: "transition.committed", store.KindWithdraw: "transition.committed"}
	if name, known := names[kind]; known {
		return name
	}
	return kind
}

// refusals names the record of a refused change.
func refusals(kind string) string {
	switch {
	case slices.Contains([]string{store.KindActivate, store.KindConfirm, store.KindRollback}, kind):
		return "cpa.rejected"
	case kind == store.KindCreate || kind == store.KindRevoke:
		return "tpo.rejected"
	}
	return "transition.rejected"
}

// blank removes what a repeated answer may leave out: the generation, which
// memory holds only until a stop, and, from a refusal, the names that the
// stored refusal does not keep.
func blank(body string, status int) string {
	o := outcomeOf(body)
	switch {
	case o.Transition == "":
		return body
	case status == http.StatusOK:
		o.Generation = ""
	default:
		o.Override, o.Disposition, o.Target = 0, "", ""
	}
	return string(mustJSON(o))
}

// outcomeOf reads the answer of a policy operation; the answer of a block has
// no transition ID.
func outcomeOf(body string) Outcome {
	var o Outcome
	if err := json.Unmarshal([]byte(body), &o); err != nil {
		panic(err)
	}
	return o
}
