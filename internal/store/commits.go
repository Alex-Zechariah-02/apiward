// Transactional commits and publication and audit markers.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
)

func (s *DB) Transition(ctx context.Context, id string) (TransitionRecord, bool, error) {
	var t TransitionRecord
	var revision, candidate, audited sql.NullInt64
	var committed int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, kind, actor, target, expected, digest, outcome, reason, coalesce(field, ''), result_revision, result_candidate, audited_at, committed_at
		FROM transition WHERE id = ?`, id).
		Scan(&t.ID, &t.Kind, &t.Actor, &t.Target, &t.Expected, &t.Digest, &t.Outcome, &t.Reason, &t.Field, &revision, &candidate, &audited, &committed)
	if errors.Is(err, sql.ErrNoRows) {
		return TransitionRecord{}, false, nil
	}
	if err != nil {
		return TransitionRecord{}, false, err
	}
	t.Revision, t.Candidate, t.Audited = revision.Int64, candidate.Int64, audited.Valid
	t.Committed = storedTime(committed)
	return t, true, nil
}

func (s *DB) RecordRejection(ctx context.Context, t TransitionRecord, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO transition (id, kind, actor, target, expected, digest, outcome, reason, field, committed_at)
		VALUES (?, ?, ?, ?, ?, ?, 'rejected', ?, NULLIF(?, ''), ?)`,
		t.ID, t.Kind, t.Actor, t.Target, t.Expected, t.Digest, t.Reason, t.Field, now.UnixMilli())
	return err
}

// CommitRevision atomically stores a new revision, makes it the active base,
// applies the deployment mode and candidate changes that go with it, and
// records the committed transition. This is the authoritative commit point;
// the runtime pointer swap follows it. History that only revisions older than
// the newest change.Keep need is deleted in the same transaction.
func (s *DB) CommitRevision(ctx context.Context, t TransitionRecord, change RevisionChange, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	result, err := tx.ExecContext(ctx, `
		INSERT INTO revision (parent, origin, document, checksum, actor, created_at) VALUES (NULLIF(?, 0), ?, ?, ?, ?, ?)`,
		change.Parent, change.Origin, change.Document, DocumentChecksum(change.Document), change.Actor, now.UnixMilli())
	if err != nil {
		return 0, err
	}
	revision, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	fault.CrashPoint(fault.CommitPartway)
	if change.Deadline.IsZero() {
		_, err = tx.ExecContext(ctx, `UPDATE base SET confirmed = ?, provisional = NULL, deadline = NULL WHERE id = 1`, revision)
	} else {
		// The activation record holds the rollback target and deadline; the
		// base may point at a provisional revision only through it.
		_, err = tx.ExecContext(ctx, `
			INSERT INTO activation (revision, candidate, rollback_target, deadline, activated_at, actor)
			VALUES (?, ?, ?, ?, ?, ?)`,
			revision, change.Candidate, change.Parent, change.Deadline.UnixMilli(), now.UnixMilli(), change.Actor)
		if err == nil {
			err = updateOne(ctx, tx, `UPDATE base SET provisional = ?, deadline = ? WHERE id = 1 AND confirmed = ? AND provisional IS NULL`,
				revision, change.Deadline.UnixMilli(), change.Parent)
		}
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE deployment SET mode = ? WHERE id = 1`, change.Mode); err != nil {
		return 0, err
	}
	if change.Candidate != 0 {
		if err := updateOne(ctx, tx, `UPDATE candidate SET status = 'established' WHERE id = ? AND status = 'validated'`, change.Candidate); err != nil {
			return 0, fmt.Errorf("establishing candidate %d: %w", change.Candidate, err)
		}
	}
	t.Revision = revision
	t.Candidate = change.Candidate
	if err := insertCommitted(ctx, tx, t, now); err != nil {
		return 0, err
	}
	pruned, err := prune(ctx, tx, change.Keep)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if pruned {
		// The revision is in force: the end of the request must not report a failed clean-up.
		s.incrementalVacuum(context.WithoutCancel(ctx))
	}
	return revision, nil
}

// CommitResolution records the final disposition of the provisional base and
// the base that follows it, in one transaction: confirmation makes the
// provisional revision the confirmed base, every other disposition leaves the
// earlier confirmed base active. Both guarded updates fail unless the
// provisional base is still the one the caller resolved. The kind of t names
// the disposition (Disposition); a kind that ends no provisional base fails.
func (s *DB) CommitResolution(ctx context.Context, t TransitionRecord, a Authority, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := resolveProvisional(ctx, tx, t, a, now); err != nil {
		return err
	}
	return tx.Commit()
}

// resolveProvisional records t, the disposition of the provisional base of a
// and the confirmed base that follows it in tx.
func resolveProvisional(ctx context.Context, tx *sql.Tx, t TransitionRecord, a Authority, now time.Time) error {
	disposition := Disposition(t.Kind) // the schema refuses an empty one
	if err := insertCommitted(ctx, tx, t, now); err != nil {
		return err
	}
	if err := updateOne(ctx, tx, `
		UPDATE activation SET disposition = ?, resolved_at = ?, resolved_by = ?, resolution = ?
		WHERE revision = ? AND disposition IS NULL`,
		disposition, now.UnixMilli(), t.Actor, t.ID, a.Provisional); err != nil {
		return fmt.Errorf("resolving revision %d: %w", a.Provisional, err)
	}
	confirmed := a.Confirmed
	if disposition == DispositionConfirmed {
		confirmed = a.Provisional
	}
	if err := updateOne(ctx, tx, `
		UPDATE base SET confirmed = ?, provisional = NULL, deadline = NULL WHERE id = 1 AND provisional = ?`,
		confirmed, a.Provisional); err != nil {
		return fmt.Errorf("ending provisional revision %d: %w", a.Provisional, err)
	}
	return nil
}

// CommitCandidate stores a validated candidate with its committed
// transition, first deleting the oldest unused candidates past MaxUnused.
func (s *DB) CommitCandidate(ctx context.Context, t TransitionRecord, c CandidateRecord, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if err := trimCandidates(ctx, tx); err != nil {
		return 0, err
	}

	result, err := tx.ExecContext(ctx, `
		INSERT INTO candidate (parent, document, checksum, deny_all, status, actor, created_at)
		VALUES (NULLIF(?, 0), ?, ?, ?, 'validated', ?, ?)`,
		c.Parent, c.Document, c.Checksum, c.DenyAll, c.Actor, now.UnixMilli())
	if err != nil {
		return 0, err
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, err
	}
	t.Candidate = id
	if err := insertCommitted(ctx, tx, t, now); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// CommitWithdrawal withdraws a validated candidate with its committed
// transition.
func (s *DB) CommitWithdrawal(ctx context.Context, t TransitionRecord, id int64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := updateOne(ctx, tx, `UPDATE candidate SET status = 'withdrawn' WHERE id = ? AND status = 'validated'`, id); err != nil {
		return err
	}
	t.Candidate = id
	if err := insertCommitted(ctx, tx, t, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ErrNotUpdated reports that a guarded update found no matching row, so the
// state it depended on had changed.
var ErrNotUpdated = errors.New("no matching row")

func updateOne(ctx context.Context, tx *sql.Tx, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrNotUpdated
	}
	return nil
}

func insertCommitted(ctx context.Context, tx *sql.Tx, t TransitionRecord, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO transition (id, kind, actor, target, expected, digest, outcome, reason,
			result_revision, result_candidate, committed_at)
		VALUES (?, ?, ?, ?, ?, ?, 'committed', '', NULLIF(?, 0), NULLIF(?, 0), ?)`,
		t.ID, t.Kind, t.Actor, t.Target, t.Expected, t.Digest, t.Revision, t.Candidate, now.UnixMilli())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE deployment SET high_water = MAX(high_water, ?) WHERE id = 1`, now.UnixMilli())
	return err
}

// MarkPublished records that the runtime now serves the transition's result.
// It is a receipt only; authority was established by the commit.
func (s *DB) MarkPublished(ctx context.Context, id string, how string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE transition SET published_at = ?, published_by = ? WHERE id = ? AND published_at IS NULL`,
		now.UnixMilli(), how, id)
	return err
}

// Unpublished lists committed transitions that changed the effective policy,
// by producing a revision or by creating or ending an override, but have no
// publication receipt.
// The named kinds are the republish set of the kind table in kinds.go.
func (s *DB) Unpublished(ctx context.Context) ([]string, error) {
	list := republish()
	marks := strings.TrimSuffix(strings.Repeat("?,", len(list)), ",")
	args := make([]any, len(list))
	for i, kind := range list {
		args[i] = kind
	}
	return s.ids(ctx, `SELECT id FROM transition
		WHERE outcome = 'committed' AND (result_revision IS NOT NULL OR kind IN (`+marks+`)) AND published_at IS NULL ORDER BY rowid`, args...)
}

// MarkAudited records that the transition's outcome event was durably written.
func (s *DB) MarkAudited(ctx context.Context, id string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE transition SET audited_at = ? WHERE id = ? AND audited_at IS NULL`, now.UnixMilli(), id)
	return err
}

// Unaudited lists transitions whose outcome event has no audit receipt.
func (s *DB) Unaudited(ctx context.Context) ([]string, error) {
	return s.ids(ctx, `SELECT id FROM transition WHERE audited_at IS NULL ORDER BY rowid`)
}

func (s *DB) ids(ctx context.Context, query string, args ...any) (ids []string, err error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *DB) RaiseHighWater(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE deployment SET high_water = MAX(high_water, ?) WHERE id = 1`, now.UnixMilli())
	return err
}
