// Block changes and the shared commit and replay path for control receipts.

package controller

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// controlError is a control change's error body. outcome is the disposition
// stored under the change's transition; an empty one is left out.
func controlError(code, outcome string) json.RawMessage {
	fields := map[string]string{"error": code}
	if outcome != "" {
		fields["outcome"] = outcome
	}
	body, err := json.Marshal(fields)
	if err != nil {
		panic(fmt.Errorf("encoding a control error: %w", err))
	}
	return body
}

// stored is the disposition o reports as stored under its transition, or
// empty for a refusal made without one: a store or readiness failure.
func stored(o Outcome) string {
	if o.Reason == reasonStoreError || o.Reason == reasonUnavailable {
		return ""
	}
	return o.Outcome
}

// replayControl uses the existing actor-scoped transition identity and digest;
// its successful body is the original response, even after later mutations.
// The caller holds c.mu.
func (c *Controller) replayControl(ctx context.Context, t store.TransitionRecord) (json.RawMessage, int, bool) {
	if !c.ready() {
		c.unavailableOutcome(t.ID, t.Actor)
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable, true
	}
	outcome, status, done := c.replay(ctx, t)
	if !done {
		return nil, 0, false
	}
	if status != http.StatusOK {
		return controlError(strings.ToLower(outcome.Reason), stored(outcome)), status, true
	}
	body, err := c.store.ControlResult(ctx, t.ID)
	if err != nil {
		c.storeFailure(t.ID, err)
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable, true
	}
	return body, status, true
}

func (c *Controller) rejectControl(ctx context.Context, t store.TransitionRecord, reason string, now time.Time) (json.RawMessage, int) {
	outcome, status := c.reject(ctx, t, reason, "", now)
	return controlError(strings.ToLower(outcome.Reason), stored(outcome)), status
}

// command is one control change: its transition, the receipt it answers
// with, the store change it commits (nil: none) and the publication that puts
// it in force.
type command struct {
	record  store.TransitionRecord
	receipt any
	change  func(*sql.Tx) error
	publish func()
}

// finishControl follows the same durable intent, commit, publication and audit
// sequence as policy mutations. A lost acknowledgement is retried by identity;
// it never re-applies a block or re-reads keys as a hidden retry.
func (c *Controller) finishControl(ctx context.Context, cmd command, now time.Time) (json.RawMessage, int) {
	t := cmd.record
	body, err := json.Marshal(cmd.receipt)
	if err != nil {
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	if err := c.commitAudit(ctx, audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Actor: t.Actor}); err != nil {
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	fault.CrashPoint("before-commit")
	if err := c.store.CommitControl(ctx, t, body, cmd.change, now); err != nil {
		c.commitFailure(ctx, t.ID, err)
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	fault.CrashPoint("after-commit")
	cmd.publish()
	fault.CrashPoint("after-swap")
	c.markPublished(ctx, t.ID, now)
	fault.CrashPoint("after-receipt")
	// A gateway changed only by control changes commits no revision, so
	// revision pruning alone would never bound its history.
	if err := c.store.PruneControls(ctx, c.config.HistoryKeep); err != nil {
		c.logger.Error("pruning control history", "error", err)
	}
	outcome, status := c.finish(ctx, committedReceipt(t, nil, nil, ""), audit.Event{Kind: t.Kind, Transition: t.ID, Actor: t.Actor, Target: t.Target})
	if status != http.StatusOK {
		// The change is committed and in force; only its outcome event is
		// missing, which "gateway_unavailable" would deny.
		return controlError(strings.ToLower(outcome.Reason), stored(outcome)), status
	}
	return body, status
}

// checkUnblock runs under mu after replay. Missing entries take precedence over a stale tag.
func checkUnblock[T store.BlockedAccount | store.BlockedAddress](ctx context.Context, c *Controller, t store.TransitionRecord, now time.Time, entry T, found bool, match *string) (json.RawMessage, int) {
	if !found {
		return c.rejectControl(ctx, t, reasonNotFound, now)
	}
	if match == nil {
		return nil, 0
	}
	tag, err := store.BlockTag(entry)
	if err != nil {
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	if tag != *match {
		return c.rejectControl(ctx, t, reasonPrecondition, now)
	}
	return nil, 0
}

func (c *Controller) changeBlock(ctx context.Context, t store.TransitionRecord, reason string, match *string) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := c.clock.Now().UTC().Truncate(time.Millisecond)
	current := c.blocked.Load()
	if current == nil {
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	previous, found := current.Find(t.Target)
	var next store.BlockedAccounts
	cmd := command{record: t}
	if t.Kind == store.KindAccountBlock {
		if !found && current.Len() >= store.MaxBlockedAccounts {
			return c.rejectControl(ctx, t, reasonLimitExceeded, now)
		}
		entry := store.BlockedAccount{Subject: t.Target, Reason: reason, BlockedBy: t.Actor, BlockedAt: now}
		if found && previous.Reason == reason {
			entry = previous
		}
		next = current.With(entry)
		cmd.receipt = entry
		cmd.change = func(tx *sql.Tx) error { return store.SaveBlockedAccount(ctx, tx, entry) }
	} else {
		if body, status := checkUnblock(ctx, c, t, now, previous, found, match); body != nil {
			return body, status
		}
		next = current.Without(t.Target)
		cmd.receipt = map[string]any{"subject": t.Target, "unblocked": true}
		cmd.change = func(tx *sql.Tx) error { return store.DeleteBlockedAccount(ctx, tx, t.Target) }
	}
	cmd.publish = func() {
		c.blocked.Store(&next)
		c.changes.Add(1)
	}
	return c.finishControl(ctx, cmd, now)
}

// changeAddress blocks or unblocks one range. Expired entries are dropped
// from the list and the store by the same write; an expired entry is not
// found. Blocking again with the same reason and expiry keeps the entry.
func (c *Controller) changeAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress, match *string) (json.RawMessage, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if body, status, done := c.replayControl(ctx, t); done {
		return body, status
	}
	now := c.clock.Now().UTC().Truncate(time.Millisecond)
	current := c.addresses.Load()
	if current == nil {
		return controlError("gateway_unavailable", ""), http.StatusServiceUnavailable
	}
	next := make(map[string]store.BlockedAddress, len(current.list))
	maps.Copy(next, current.list)
	maps.DeleteFunc(next, func(_ string, e store.BlockedAddress) bool { return !e.Active(now) })
	entry = entry.Owned()
	previous, found := next[entry.Range]
	cmd := command{record: t}
	if t.Kind == store.KindAddressBlock {
		if !expiryAhead(entry, now) {
			return []byte("{\"error\":\"bad_request\",\"field\":\"expires_at\"}"), http.StatusBadRequest
		}
		if !found && len(next) >= store.MaxBlockedAddresses {
			return c.rejectControl(ctx, t, reasonLimitExceeded, now)
		}
		entry.BlockedBy, entry.BlockedAt = t.Actor, now
		if found && previous.Reason == entry.Reason && sameExpiry(previous.ExpiresAt, entry.ExpiresAt) {
			entry = previous
		}
		next[entry.Range] = entry
		cmd.receipt = entry
		cmd.change = func(tx *sql.Tx) error { return store.SaveBlockedAddress(ctx, tx, entry, now) }
	} else {
		if body, status := checkUnblock(ctx, c, t, now, previous, found, match); body != nil {
			return body, status
		}
		delete(next, entry.Range)
		cmd.receipt = map[string]any{"range": entry.Range, "unblocked": true}
		cmd.change = func(tx *sql.Tx) error { return store.DeleteBlockedAddress(ctx, tx, entry.Range, now) }
	}
	cmd.publish = func() {
		c.publishAddresses(next)
		c.changes.Add(1)
	}
	return c.finishControl(ctx, cmd, now)
}

// expiryAhead reports whether entry has no expiry or one a minute to 30 days
// after now: a timed block is never already over and lapses within a month.
func expiryAhead(entry store.BlockedAddress, now time.Time) bool {
	if entry.ExpiresAt == nil {
		return true
	}
	ahead := entry.ExpiresAt.Sub(now)
	return ahead >= store.MinAddressExpiry && ahead <= store.MaxAddressExpiry
}

// sameExpiry reports whether two optional expiries are both absent or name
// the same instant, whatever their time zones.
func sameExpiry(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Block adds t's subject to the blocked accounts, or keeps an entry with the
// same reason, and records t's receipt. Each method here sets t's kind
// itself, so a caller cannot run one change under another's name.
func (c *Controller) Block(ctx context.Context, t store.TransitionRecord, reason string) (json.RawMessage, int) {
	t.Kind = store.KindAccountBlock
	return c.changeBlock(ctx, t, reason, nil)
}

// Unblock removes t's subject if match is nil or names its current block.
func (c *Controller) Unblock(ctx context.Context, t store.TransitionRecord, match *string) (json.RawMessage, int) {
	t.Kind = store.KindAccountUnblock
	return c.changeBlock(ctx, t, "", match)
}

// BlockAddress adds entry's range to the blocked address list.
func (c *Controller) BlockAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress) (json.RawMessage, int) {
	t.Kind = store.KindAddressBlock
	return c.changeAddress(ctx, t, entry, nil)
}

// UnblockAddress removes entry's range if match is nil or names its current block.
func (c *Controller) UnblockAddress(ctx context.Context, t store.TransitionRecord, entry store.BlockedAddress, match *string) (json.RawMessage, int) {
	t.Kind = store.KindAddressUnblock
	return c.changeAddress(ctx, t, entry, match)
}
