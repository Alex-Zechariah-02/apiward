// Pruning of the history tables: when a revision is committed, the rows only
// older revisions need are deleted in the same transaction, and after a
// control change the oldest control transitions past the kept number are
// deleted, so the database stops growing with every change. The audit log
// files stay the full record.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
)

const vacuumPages = 256

// incrementalVacuum returns up to vacuumPages freed pages to the file system
// outside the transaction; errors are logged and never fail a committed change.
func (s *DB) incrementalVacuum(ctx context.Context) {
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", vacuumPages)); err != nil {
		slog.Error("incremental vacuum after pruning failed", "error", err)
		return
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		slog.Error("wal checkpoint after incremental vacuum failed", "error", err)
	}
}

// spareRevision holds for a revision r that no remaining row needs: not a
// base, not named by an activation or an override, not the result of a kept
// transition. Parent links are cleared before the delete, so they do not count.
const spareRevision = `
	NOT EXISTS (SELECT 1 FROM base WHERE confirmed = r.id OR provisional = r.id)
	AND NOT EXISTS (SELECT 1 FROM activation AS a WHERE a.revision = r.id OR a.rollback_target = r.id)
	AND NOT EXISTS (SELECT 1 FROM override AS o WHERE o.base = r.id)
	AND NOT EXISTS (SELECT 1 FROM transition AS t WHERE t.result_revision = r.id)`

// removableTransition requires an audit receipt and no reference from a kept
// activation or override.
const removableTransition = `audited_at IS NOT NULL
	AND id NOT IN (SELECT resolution FROM activation WHERE resolution IS NOT NULL)
	AND id NOT IN (SELECT creation FROM override)
	AND id NOT IN (SELECT resolution FROM override WHERE resolution IS NOT NULL)`

// spareTransition selects removable transitions before the oldest kept
// revision (?1), using its creation time (?2) for transitions without a revision.
const spareTransition = `
	(result_revision < ?1 OR result_revision IS NULL AND committed_at < ?2)
	AND ` + removableTransition

type pruneStep struct {
	query  string
	byTime bool
}

// pruning runs oldest reference first, so no delete meets a row that still
// points at what it removes. The newest override and candidate always stay:
// their tables number new rows from the highest ID present, and an ID is
// never given out twice. byTime marks the steps that also take ?2.
// Audit recovery and replay need the lifecycle records until both receipts exist.
func pruning() []pruneStep {
	return []pruneStep{
		{`DELETE FROM activation WHERE disposition IS NOT NULL AND revision < ?1
		AND NOT EXISTS (SELECT 1 FROM transition AS t WHERE t.audited_at IS NULL
			AND (t.result_revision = activation.revision OR t.id = activation.resolution))`, false},
		{`DELETE FROM override WHERE status <> 'active' AND base < ?1 AND id < (SELECT max(id) FROM override)
		AND NOT EXISTS (SELECT 1 FROM transition AS t WHERE t.audited_at IS NULL
			AND t.id IN (override.creation, override.resolution))`, false},
		{`DELETE FROM control_result WHERE transition IN (SELECT id FROM transition WHERE` + spareTransition + `)`, true},
		{`DELETE FROM transition WHERE` + spareTransition, true},
		{`DELETE FROM candidate WHERE parent < ?1 AND id < (SELECT max(id) FROM candidate)
		AND NOT EXISTS (SELECT 1 FROM activation AS a WHERE a.candidate = candidate.id)
		AND NOT EXISTS (SELECT 1 FROM transition AS t WHERE t.result_candidate = candidate.id)`, false},
		{`UPDATE candidate SET parent = NULL WHERE parent IN (SELECT r.id FROM revision AS r WHERE r.id < ?1 AND` + spareRevision + `)`, false},
		{`UPDATE revision SET parent = NULL WHERE parent IN (SELECT r.id FROM revision AS r WHERE r.id < ?1 AND` + spareRevision + `)`, false},
		{`DELETE FROM revision AS r WHERE r.id < ?1 AND` + spareRevision, false},
	}
}

// maxPruned bounds the revisions, or the control transitions, that one change
// deletes, oldest first. Each delete reads the tables that may name the row, so
// the surplus after a much lower limit would outlast the time of a change. The
// changes after it delete the rest.
const maxPruned = 50

// prune keeps the newest keep revisions and deletes what only older ones
// need, at most maxPruned revisions; keep 0 deletes nothing. It reports
// whether any row was deleted. A row
// in use (the schema's *_kept triggers name them) is never deleted, nor
// anything it references.
func prune(ctx context.Context, tx *sql.Tx, keep int) (bool, error) {
	if keep <= 0 {
		return false, nil
	}
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM revision`).Scan(&held); err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	if held < keep {
		return false, nil
	}
	var oldest, created int64
	err := tx.QueryRowContext(ctx, `SELECT id, created_at FROM revision ORDER BY id LIMIT 1 OFFSET ?`, min(held-keep, maxPruned)).Scan(&oldest, &created)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	deleted := false
	for _, step := range pruning() {
		args := []any{oldest}
		if step.byTime {
			args = append(args, created)
		}
		res, err := tx.ExecContext(ctx, step.query, args...)
		if err != nil {
			return false, fmt.Errorf("pruning history: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, fmt.Errorf("pruning history: %w", err)
		}
		deleted = deleted || n > 0
	}
	return deleted, nil
}

// spareControl selects the oldest removable control transitions before ?1, at
// most ?2, in the commit order of the history, even after a clock reset.
const spareControl = `SELECT id FROM transition WHERE
	result_revision IS NULL AND result_candidate IS NULL AND rowid < ?1
	AND ` + removableTransition + ` ORDER BY rowid LIMIT ?2`

// PruneControls keeps the newest keep control transitions with their
// recorded answers and deletes older ones, at most maxPruned; keep 0 deletes
// nothing. A gateway
// changed only by control changes (blocks, keys, administrators) commits no
// revision, so revision pruning alone would never bound them.
func (s *DB) PruneControls(ctx context.Context, keep int) (err error) {
	if keep <= 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx, &err)
	var bound int64
	err = tx.QueryRowContext(ctx, `SELECT rowid FROM transition WHERE result_revision IS NULL AND result_candidate IS NULL
		ORDER BY rowid DESC LIMIT 1 OFFSET ?`, keep-1).Scan(&bound)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pruning control history: %w", err)
	}
	deleted := false
	for _, query := range []string{
		`DELETE FROM control_result WHERE transition IN (` + spareControl + `)`,
		`DELETE FROM transition WHERE id IN (` + spareControl + `)`,
	} {
		res, err := tx.ExecContext(ctx, query, bound, maxPruned)
		if err != nil {
			return fmt.Errorf("pruning control history: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("pruning control history: %w", err)
		}
		deleted = deleted || n > 0
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if deleted {
		s.incrementalVacuum(ctx)
	}
	return nil
}

// MaxUnused is how many unused candidates (staged or withdrawn, never
// activated) the database keeps: at the 64 KiB policy ceiling about
// 6.4 MiB. Staging past it deletes the oldest, so repeated staging cannot
// fill the disk the audit log shares.
const MaxUnused = 100

// unusedCandidate holds for a candidate c no activation names whose staging
// and withdrawal records are durably audited.
const unusedCandidate = `c.status IN ('validated', 'withdrawn')
	AND NOT EXISTS (SELECT 1 FROM activation AS a WHERE a.candidate = c.id)
	AND NOT EXISTS (SELECT 1 FROM transition AS t WHERE t.result_candidate = c.id AND t.audited_at IS NULL)`

// trimming deletes the oldest unused candidates past ?1 to keep, with the
// transitions that produced them, child rows first.
func trimming() []string {
	return []string{
		`DELETE FROM control_result WHERE transition IN (SELECT id FROM transition WHERE result_candidate IN
		(SELECT c.id FROM candidate AS c WHERE ` + unusedCandidate + ` ORDER BY c.id LIMIT ?1))`,
		`DELETE FROM transition WHERE result_candidate IN
		(SELECT c.id FROM candidate AS c WHERE ` + unusedCandidate + ` ORDER BY c.id LIMIT ?1)`,
		`DELETE FROM candidate WHERE id IN
		(SELECT c.id FROM candidate AS c WHERE ` + unusedCandidate + ` ORDER BY c.id LIMIT ?1)`,
	}
}

// trimCandidates makes room for one more candidate: when MaxUnused unused
// candidates exist, it deletes the oldest so MaxUnused-1 remain.
func trimCandidates(ctx context.Context, tx *sql.Tx) error {
	var unused int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM candidate AS c WHERE `+unusedCandidate).Scan(&unused); err != nil {
		return fmt.Errorf("trimming candidates: %w", err)
	}
	excess := unused - (MaxUnused - 1)
	if excess <= 0 {
		return nil
	}
	for _, query := range trimming() {
		if _, err := tx.ExecContext(ctx, query, excess); err != nil {
			return fmt.Errorf("trimming candidates: %w", err)
		}
	}
	return nil
}
