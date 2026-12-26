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
	"strings"
)

const (
	vacuumPages = 256
	maxPruned   = 50
	idChunk     = 500
)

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

const (
	unauditedChange = `(SELECT id FROM transition WHERE audited_at IS NULL)`

	finishedActivationFull = ` disposition IS NOT NULL AND revision < ?1
		AND revision NOT IN (SELECT result_revision FROM transition WHERE audited_at IS NULL AND result_revision IS NOT NULL)
		AND resolution NOT IN ` + unauditedChange
	finishedActivationAudited = ` disposition IS NOT NULL AND revision < ?1`

	finishedOverrideFull = ` status <> 'active' AND base < ?1 AND id < (SELECT max(id) FROM override)
		AND creation NOT IN ` + unauditedChange + ` AND resolution NOT IN ` + unauditedChange
	finishedOverrideAudited = ` status <> 'active' AND base < ?1 AND id < (SELECT max(id) FROM override)`

	keptTransitions = `WITH kept_tx (id) AS MATERIALIZED (
		SELECT resolution FROM activation WHERE resolution IS NOT NULL
		UNION SELECT creation FROM override
		UNION SELECT resolution FROM override WHERE resolution IS NOT NULL)`

	spareRevision = ` r.id NOT IN (
		SELECT confirmed FROM base WHERE confirmed IS NOT NULL UNION SELECT provisional FROM base WHERE provisional IS NOT NULL
		UNION SELECT revision FROM activation UNION SELECT rollback_target FROM activation
		UNION SELECT base FROM override UNION SELECT result_revision FROM transition WHERE result_revision IS NOT NULL)`

	spareCandidates = `DELETE FROM candidate WHERE parent < ?1 AND id < (SELECT max(id) FROM candidate)
		AND id NOT IN (SELECT candidate FROM activation)
		AND id NOT IN (SELECT result_candidate FROM transition WHERE result_candidate IS NOT NULL)`
)

func firstLater(hasUnaudited bool) string {
	act, ov := finishedActivationAudited, finishedOverrideAudited
	if hasUnaudited {
		act, ov = finishedActivationFull, finishedOverrideFull
	}
	return `WITH ended_activation (revision) AS MATERIALIZED (SELECT revision FROM activation WHERE` + act + `),
		ended_override (id) AS MATERIALIZED (SELECT id FROM override WHERE` + ov + `),
		open_activation AS MATERIALIZED (SELECT * FROM activation WHERE revision NOT IN ended_activation),
		open_override AS MATERIALIZED (SELECT * FROM override WHERE id NOT IN ended_override),
		spent (id, revision) AS MATERIALIZED (SELECT id, result_revision FROM transition WHERE result_revision < ?1 AND audited_at IS NOT NULL
			AND id NOT IN (SELECT resolution FROM open_activation WHERE resolution IS NOT NULL UNION SELECT creation FROM open_override
				UNION SELECT resolution FROM open_override WHERE resolution IS NOT NULL))
		SELECT revision FROM ended_activation UNION SELECT base FROM override WHERE id IN ended_override UNION SELECT revision FROM spent
		UNION SELECT id FROM revision WHERE id < ?1 AND id NOT IN (
			SELECT confirmed FROM base WHERE confirmed IS NOT NULL UNION SELECT provisional FROM base WHERE provisional IS NOT NULL
			UNION SELECT revision FROM open_activation UNION SELECT rollback_target FROM open_activation UNION SELECT base FROM open_override
			UNION SELECT result_revision FROM transition WHERE result_revision IS NOT NULL AND id NOT IN (SELECT id FROM spent))
		ORDER BY 1 LIMIT 1 OFFSET ?2`
}

// prune keeps the newest keep revisions and deletes what only older ones
// need, for at most maxPruned revisions; keep 0 deletes nothing. It reports
// whether any row was deleted. A row in use (the schema's *_kept triggers name
// them) is never deleted, nor anything it references, and does not hold back
// the newer rows that may go.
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
	if err := tx.QueryRowContext(ctx, `SELECT id FROM revision ORDER BY id LIMIT 1 OFFSET ?`, held-keep).Scan(&oldest); err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	var hasUnaudited bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM transition WHERE audited_at IS NULL)`).Scan(&hasUnaudited); err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	// Every value in firstLater is a distinct revision ID < oldest, so OFFSET maxPruned is empty when held-keep <= maxPruned.
	if held-keep > maxPruned {
		if err := tx.QueryRowContext(ctx, firstLater(hasUnaudited), oldest, maxPruned).Scan(&oldest); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, fmt.Errorf("pruning history: %w", err)
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT created_at FROM revision WHERE id = ?`, oldest).Scan(&created); err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	deleted := false
	if held > keep {
		actWhere, ovWhere := finishedActivationAudited, finishedOverrideAudited
		if hasUnaudited {
			actWhere, ovWhere = finishedActivationFull, finishedOverrideFull
		}
		for _, q := range []string{`DELETE FROM activation WHERE` + actWhere, `DELETE FROM override WHERE` + ovWhere} {
			d, err := execAffected(ctx, tx, q, oldest)
			if err != nil {
				return false, fmt.Errorf("pruning history: %w", err)
			}
			deleted = deleted || d
		}
	}
	txIDs, err := spareTransitions(ctx, tx, oldest, created, held > keep)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	d, err := execBatch(ctx, tx, []string{`DELETE FROM control_result WHERE transition IN (`, `DELETE FROM transition WHERE id IN (`}, txIDs)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	deleted = deleted || d
	if held <= keep {
		return deleted, nil
	}
	d, err = execAffected(ctx, tx, spareCandidates, oldest)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	deleted = deleted || d
	revIDs, err := queryColumn[int64](ctx, tx, `SELECT r.id FROM revision AS r WHERE r.id < ?1 AND`+spareRevision, oldest)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	d, err = execBatch(ctx, tx, []string{
		`UPDATE candidate SET parent = NULL WHERE parent IN (`,
		`UPDATE revision SET parent = NULL WHERE parent IN (`,
		`DELETE FROM revision WHERE id IN (`,
	}, revIDs)
	if err != nil {
		return false, fmt.Errorf("pruning history: %w", err)
	}
	return deleted || d, nil
}

func spareTransitions(ctx context.Context, tx *sql.Tx, oldest, created int64, hasOld bool) ([]string, error) {
	if hasOld {
		return queryColumn[string](ctx, tx, keptTransitions+`
			SELECT id FROM transition WHERE audited_at IS NOT NULL AND id NOT IN kept_tx AND result_revision < ?1
			UNION ALL SELECT id FROM (SELECT id FROM transition
				WHERE result_revision IS NULL AND committed_at < ?2 AND audited_at IS NOT NULL AND id NOT IN kept_tx
				ORDER BY rowid LIMIT ?3)`, oldest, created, maxPruned)
	}
	return queryColumn[string](ctx, tx, keptTransitions+`
		SELECT id FROM transition WHERE result_revision IS NULL AND committed_at < ?1 AND audited_at IS NOT NULL AND id NOT IN kept_tx
		ORDER BY rowid LIMIT ?2`, created, maxPruned)
}

// PruneControls keeps the newest keep control transitions with their recorded
// answers and deletes older ones, at most maxPruned; keep 0 deletes nothing.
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
	err = tx.QueryRowContext(ctx, `SELECT rowid FROM transition WHERE result_revision IS NULL AND result_candidate IS NULL ORDER BY rowid DESC LIMIT 1 OFFSET ?`, keep-1).Scan(&bound)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("pruning control history: %w", err)
	}
	ids, err := queryColumn[string](ctx, tx, keptTransitions+`
		SELECT id FROM transition WHERE result_revision IS NULL AND result_candidate IS NULL AND rowid < ?1 AND audited_at IS NOT NULL AND id NOT IN kept_tx ORDER BY rowid LIMIT ?2`, bound, maxPruned)
	if err != nil {
		return fmt.Errorf("pruning control history: %w", err)
	}
	deleted, err := execBatch(ctx, tx, []string{`DELETE FROM control_result WHERE transition IN (`, `DELETE FROM transition WHERE id IN (`}, ids)
	if err != nil {
		return fmt.Errorf("pruning control history: %w", err)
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
// activated) the database keeps.
const MaxUnused = 100

// unusedCandidate holds for a candidate c no activation names whose staging
// and withdrawal records are durably audited.
const unusedCandidate = `c.status IN ('validated', 'withdrawn')
	AND c.id NOT IN (SELECT candidate FROM activation)
	AND c.id NOT IN (SELECT result_candidate FROM transition WHERE result_candidate IS NOT NULL AND audited_at IS NULL)`

// trimCandidates makes room for one more candidate: when MaxUnused unused
// candidates exist, it deletes the oldest so MaxUnused-1 remain.
func trimCandidates(ctx context.Context, tx *sql.Tx) error {
	unused, err := queryColumn[int64](ctx, tx, `SELECT c.id FROM candidate AS c WHERE `+unusedCandidate+` ORDER BY c.id`)
	if err != nil {
		return fmt.Errorf("trimming candidates: %w", err)
	}
	excess := len(unused) - (MaxUnused - 1)
	if excess <= 0 {
		return nil
	}
	for _, stmt := range []struct{ prefix, suffix string }{
		{`DELETE FROM control_result WHERE transition IN (SELECT id FROM transition WHERE result_candidate IN (`, `))`},
		{`DELETE FROM transition WHERE result_candidate IN (`, `)`},
		{`DELETE FROM candidate WHERE id IN (`, `)`},
	} {
		if _, err := execChunks(ctx, tx, stmt.prefix, stmt.suffix, unused[:excess]); err != nil {
			return fmt.Errorf("trimming candidates: %w", err)
		}
	}
	return nil
}

func execAffected(ctx context.Context, tx *sql.Tx, query string, args ...any) (bool, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func queryColumn[T any](ctx context.Context, tx *sql.Tx, query string, args ...any) (out []T, err error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var v T
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func execBatch[T any](ctx context.Context, tx *sql.Tx, prefixes []string, ids []T) (bool, error) {
	deleted := false
	for _, prefix := range prefixes {
		d, err := execChunks(ctx, tx, prefix, ")", ids)
		if err != nil {
			return false, err
		}
		deleted = deleted || d
	}
	return deleted, nil
}

func execChunks[T any](ctx context.Context, tx *sql.Tx, prefix, suffix string, ids []T) (bool, error) {
	deleted := false
	for start := 0; start < len(ids); start += idChunk {
		chunk := ids[start:min(start+idChunk, len(ids))]
		args := make([]any, len(chunk))
		for i, v := range chunk {
			args[i] = v
		}
		d, err := execAffected(ctx, tx, prefix+strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")+suffix, args...)
		if err != nil {
			return false, err
		}
		deleted = deleted || d
	}
	return deleted, nil
}
