// What one commit prunes: a bounded part of the surplus, past the rows that stay.

package store

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// Old revisions that must stay do not hold back the newer ones that may go, and
// what one commit deletes belongs to maxPruned revisions at most.
func TestPruneSkipsKeptRevisions(t *testing.T) {
	t.Parallel()
	const keep, kept, surplus = 100, maxPruned + 10, 2 * maxPruned
	ctx, now := t.Context(), time.Now().UTC()
	s, doc := seedHistory(t, filepath.Join(t.TempDir(), "kept.db"), kept+surplus+keep, now)
	// Each kept revision has a change that waits for its audit record and one that may go.
	for _, change := range []string{
		"UPDATE transition SET audited_at = NULL WHERE result_revision <= ?",
		`INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, result_revision, committed_at, audited_at)
			SELECT 'done-' || id, 'tpo.revoke', 'admin', 't', 'd', 'committed', '', id, created_at, created_at FROM revision WHERE id <= ?`,
	} {
		if _, err := s.db.ExecContext(ctx, change, kept); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []struct{ done, surplus int }{
		{kept - maxPruned, surplus + 1},
		{0, surplus + 2 - (2*maxPruned - kept)},
		{0, surplus + 3 - (3*maxPruned - kept)},
		{0, 0},
	} {
		if _, err := s.CommitRevision(ctx,
			TransitionRecord{ID: fmt.Sprintf("t-kept-%d", i), Kind: "policy.publish", Actor: "admin", Target: "t", Digest: "d"},
			RevisionChange{Origin: "publish", Document: doc, Actor: "admin", Mode: ModeNormal, Keep: keep}, now.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		var old, newer, done int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE id <= ?1), count(*) FILTER (WHERE id > ?1),
			(SELECT count(*) FROM transition WHERE kind = 'tpo.revoke') FROM revision`, kept).Scan(&old, &newer, &done); err != nil {
			t.Fatal(err)
		}
		if old != kept || newer != keep+want.surplus || done != want.done {
			t.Errorf("after commit %d: %d kept revisions, %d newer and %d changes that may go, want %d, %d and %d",
				i+1, old, newer, done, kept, keep+want.surplus, want.done)
		}
	}
}

// One commit deletes at most maxPruned old changes that have no revision, oldest first.
func TestPruneChangesInParts(t *testing.T) {
	t.Parallel()
	const keep, changes = 100, maxPruned + 13
	ctx, now := t.Context(), time.Now().UTC()
	s, doc := seedHistory(t, filepath.Join(t.TempDir(), "changes.db"), keep+1, now)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at)
		SELECT 'block-' || id, 'account.block', 'admin', 't', 'd', 'committed', '', ?1, ?1 FROM revision WHERE id <= ?2`, now.UnixMilli(), changes); err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{changes - maxPruned, 0} {
		if _, err := s.CommitRevision(ctx,
			TransitionRecord{ID: fmt.Sprintf("t-parts-%d", i), Kind: "policy.publish", Actor: "admin", Target: "t", Digest: "d"},
			RevisionChange{Origin: "publish", Document: doc, Actor: "admin", Mode: ModeNormal, Keep: keep}, now.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		var held, newer int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (WHERE CAST(substr(id, 7) AS INTEGER) > ?)
			FROM transition WHERE kind = 'account.block'`, maxPruned).Scan(&held, &newer); err != nil {
			t.Fatal(err)
		}
		if held != want || newer != want {
			t.Errorf("after commit %d: %d changes left, %d of them the newest, want %d", i+1, held, newer, want)
		}
	}
}

// An ended override whose creation still waits for its audit record stays with its
// revision, and does not hold back the newer revisions either.
func TestPruneSkipsUnauditedOverrides(t *testing.T) {
	t.Parallel()
	const keep, kept, surplus = 100, maxPruned + 10, maxPruned
	ctx, now := t.Context(), time.Now().UTC()
	s, doc := seedHistory(t, filepath.Join(t.TempDir(), "overrides.db"), kept+surplus+keep, now)
	for _, change := range []string{
		`INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at)
			SELECT 'made-' || id, 'tpo.create', 'admin', 't', 'd', 'committed', '', created_at FROM revision WHERE id <= ?`,
		`INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at)
			SELECT 'ended-' || id, 'tpo.revoke', 'admin', 't', 'd', 'committed', '', created_at, created_at FROM revision WHERE id <= ?`,
		`INSERT INTO override (id, type, control, operation, target, base, created_at, expires_at, actor, creation, status, resolved_at, resolved_by, resolution)
			SELECT id, 'containment', 'operation', 'read', 'operation:read', id, created_at, created_at + 60000, 'admin', 'made-' || id, 'revoked', created_at + 1, 'admin', 'ended-' || id
			FROM revision WHERE id <= ?`,
	} {
		if _, err := s.db.ExecContext(ctx, change, kept); err != nil {
			t.Fatal(err)
		}
	}
	var old, newer int
	for i := range 8 {
		if _, err := s.CommitRevision(ctx,
			TransitionRecord{ID: fmt.Sprintf("t-held-%d", i), Kind: "policy.publish", Actor: "admin", Target: "t", Digest: "d"},
			RevisionChange{Origin: "publish", Document: doc, Actor: "admin", Mode: ModeNormal, Keep: keep}, now.Add(time.Duration(i+1)*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE id <= ?1), count(*) FILTER (WHERE id > ?1) FROM revision", kept).Scan(&old, &newer); err != nil {
			t.Fatal(err)
		}
	}
	if old != kept || newer != keep {
		t.Errorf("%d revisions of the overrides and %d newer ones left, want %d and %d", old, newer, kept, keep)
	}
}
