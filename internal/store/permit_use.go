// Permit-use persistence reads and replaces the tracking window and use rows together.

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// PermitUseRow is the last time one (role, operation) pair was admitted.
type PermitUseRow struct {
	Role      string
	Operation string
	LastUsed  time.Time
}

// PermitUseState is the persisted tracking window and per-pair last-used times.
type PermitUseState struct {
	Since    time.Time
	Requests int
	Used     []PermitUseRow
}

// LoadPermitUse reads the tracking window and per-pair last-used times from one snapshot.
func (s *DB) LoadPermitUse(ctx context.Context) (state PermitUseState, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return PermitUseState{}, err
	}
	defer rollback(tx, &err)
	var sinceMS int64
	err = tx.QueryRowContext(ctx, `SELECT since, requests FROM permit_use_window WHERE id = 1`).Scan(&sinceMS, &state.Requests)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PermitUseState{}, err
	}
	if err == nil && sinceMS > 0 {
		state.Since = storedTime(sinceMS)
	}
	rows, err := tx.QueryContext(ctx, `SELECT role, operation, last_used FROM permit_use`)
	if err != nil {
		return PermitUseState{}, err
	}
	defer func() {
		if closeErr := rows.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	for rows.Next() {
		var r PermitUseRow
		var lastMS int64
		if err := rows.Scan(&r.Role, &r.Operation, &lastMS); err != nil {
			return PermitUseState{}, err
		}
		r.LastUsed = storedTime(lastMS)
		state.Used = append(state.Used, r)
	}
	return state, rows.Err()
}

// ReplacePermitUse replaces permit_use and permit_use_window in one
// transaction, dropping any permit_use rows older than cutoff.
func (s *DB) ReplacePermitUse(ctx context.Context, state PermitUseState, cutoff time.Time) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer rollback(tx, &err)

	if _, err := tx.ExecContext(ctx, `DELETE FROM permit_use`); err != nil {
		return err
	}
	cutoffMS := cutoff.UnixMilli()
	for _, r := range state.Used {
		if r.LastUsed.UnixMilli() < cutoffMS {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO permit_use (role, operation, last_used) VALUES (?, ?, ?)`,
			r.Role, r.Operation, r.LastUsed.UnixMilli()); err != nil {
			return err
		}
	}
	if state.Since.IsZero() {
		_, err = tx.ExecContext(ctx, `DELETE FROM permit_use_window WHERE id = 1`)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO permit_use_window (id, since, requests) VALUES (1, ?, ?)
			ON CONFLICT(id) DO UPDATE SET since = excluded.since, requests = excluded.requests`,
			state.Since.UnixMilli(), state.Requests)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func rollback(tx *sql.Tx, failure *error) {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		*failure = errors.Join(*failure, err)
	}
}
