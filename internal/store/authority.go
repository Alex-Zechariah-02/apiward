// Reading the deployment's authority: its mode, bases, active overrides and
// the document of the revision in force, in one read transaction.

package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Load reads the deployment's authority. Its reads share one transaction,
// so a commit between them can never mix two states.
func (s *DB) Load(ctx context.Context) (a Authority, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Authority{}, fmt.Errorf("%w: reading base state: %w", ErrUnavailable, err)
	}
	defer rollback(tx, &err)
	return load(ctx, tx)
}

// load reads the authority through q, which holds one read transaction.
func load(ctx context.Context, q querier) (Authority, error) {
	var a Authority
	var highWater int64
	var provisional, deadline sql.NullInt64
	err := q.QueryRowContext(ctx, `
		SELECT d.mode, d.installation, coalesce(d.recovery_episode, ''), d.high_water,
			coalesce(b.confirmed, 0), b.provisional, b.deadline
		FROM deployment d, base b WHERE d.id = 1 AND b.id = 1`).
		Scan(&a.Mode, &a.Installation, &a.Episode, &highWater, &a.Confirmed, &provisional, &deadline)
	if err != nil {
		return Authority{}, fmt.Errorf("%w: reading base state: %w", ErrUnavailable, err)
	}
	a.HighWater = storedTime(highWater)
	a.Revision = a.Confirmed
	if provisional.Valid {
		a.Provisional = provisional.Int64
		a.Revision = provisional.Int64
		a.Deadline = storedTime(deadline.Int64)
	}
	if err := checkActivation(ctx, q, &a); err != nil {
		return Authority{}, err
	}
	a.Overrides, err = overrides(ctx, q, `WHERE status = 'active' ORDER BY id`)
	if err != nil {
		return Authority{}, fmt.Errorf("%w: reading overrides: %w", ErrUnavailable, err)
	}
	if a.Mode == ModeBootstrap && (a.Confirmed != 0 || a.Provisional != 0) {
		return Authority{}, fmt.Errorf("%w: bootstrap mode with a confirmed or provisional base", ErrUnavailable)
	}
	if a.Mode != ModeNormal {
		return a, nil
	}
	if a.Confirmed == 0 {
		return Authority{}, fmt.Errorf("%w: normal mode without a confirmed base", ErrUnavailable)
	}
	var checksum string
	if err := q.QueryRowContext(ctx, `SELECT document, checksum FROM revision WHERE id = ?`, a.Revision).
		Scan(&a.Document, &checksum); err != nil {
		return Authority{}, fmt.Errorf("%w: reading revision %d: %w", ErrUnavailable, a.Revision, err)
	}
	if DocumentChecksum(a.Document) != checksum {
		return Authority{}, fmt.Errorf("%w: revision %d checksum mismatch", ErrUnavailable, a.Revision)
	}
	return a, nil
}
