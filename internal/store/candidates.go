// Candidate and activation reads.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
)

func (s *DB) Candidate(ctx context.Context, id int64) (CandidateRecord, bool, error) {
	if err := fault.CandidateReadFault(); err != nil {
		return CandidateRecord{}, false, err
	}
	if fault.CandidateMissing() {
		return CandidateRecord{}, false, nil
	}
	var c CandidateRecord
	var parent sql.NullInt64
	var created int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, parent, document, checksum, deny_all, status, actor, created_at FROM candidate WHERE id = ?`, id).
		Scan(&c.ID, &parent, &c.Document, &c.Checksum, &c.DenyAll, &c.Status, &c.Actor, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return CandidateRecord{}, false, nil
	}
	c.Parent, c.CreatedAt = parent.Int64, storedTime(created)
	return c, err == nil, err
}

func (s *DB) Candidates(ctx context.Context, after int64, limit int) (list []CandidateRecord, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, parent, checksum, deny_all, status, actor, created_at FROM candidate
		WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	list = []CandidateRecord{}
	for rows.Next() {
		var c CandidateRecord
		var parent sql.NullInt64
		var created int64
		if err := rows.Scan(&c.ID, &parent, &c.Checksum, &c.DenyAll, &c.Status, &c.Actor, &created); err != nil {
			return nil, err
		}
		c.Parent, c.CreatedAt = parent.Int64, storedTime(created)
		list = append(list, c)
	}
	return list, rows.Err()
}

const ActivationColumns = `revision, candidate, rollback_target, deadline, activated_at, actor,
	coalesce(disposition, ''), resolved_at, coalesce(resolved_by, ''), coalesce(resolution, '')`

// ActivationKey names the column an activation is looked up by; only these
// two values exist, so no caller composes SQL.
type ActivationKey int

const (
	ByRevision ActivationKey = iota
	ByCandidate
)

// activationQueries returns the fixed query of each key.
func activationQueries() [2]string {
	return [2]string{
		ByRevision:  `SELECT ` + ActivationColumns + ` FROM activation WHERE revision = ?`,
		ByCandidate: `SELECT ` + ActivationColumns + ` FROM activation WHERE candidate = ?`,
	}
}

// Activation reads the activation record whose key column holds id.
func (s *DB) Activation(ctx context.Context, key ActivationKey, id int64) (ActivationRecord, bool, error) {
	return activation(ctx, s.db, key, id)
}

func activation(ctx context.Context, q querier, key ActivationKey, id int64) (ActivationRecord, bool, error) {
	rows, err := q.QueryContext(ctx, activationQueries()[key], id)
	if err != nil {
		return ActivationRecord{}, false, err
	}
	if !rows.Next() {
		return ActivationRecord{}, false, errors.Join(rows.Err(), rows.Close())
	}
	record, err := ScanActivation(rows)
	if err = errors.Join(err, rows.Close()); err != nil {
		return ActivationRecord{}, false, err
	}
	return record, true, nil
}

// LoadProvisional reads the deployment's authority and its provisional
// base's activation record in one transaction. The boolean is false when
// there is no provisional base.
func (s *DB) LoadProvisional(ctx context.Context) (a Authority, record ActivationRecord, found bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Authority{}, ActivationRecord{}, false, fmt.Errorf("%w: reading base state: %w", ErrUnavailable, err)
	}
	defer rollback(tx, &err)
	a, err = load(ctx, tx)
	if err != nil {
		return Authority{}, ActivationRecord{}, false, err
	}
	if a.Provisional == 0 {
		return a, ActivationRecord{}, false, nil
	}
	record, found, err = activation(ctx, tx, ByRevision, a.Provisional)
	return a, record, found, err
}

func (s *DB) Activations(ctx context.Context, after int64, limit int) (list []ActivationRecord, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+ActivationColumns+` FROM activation WHERE revision > ? ORDER BY revision LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	list = []ActivationRecord{}
	for rows.Next() {
		record, err := ScanActivation(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, record)
	}
	return list, rows.Err()
}

func ScanActivation(rows *sql.Rows) (ActivationRecord, error) {
	var r ActivationRecord
	var deadline, activated int64
	var resolved sql.NullInt64
	err := rows.Scan(&r.Revision, &r.Candidate, &r.RollbackTarget, &deadline, &activated, &r.Actor,
		&r.Disposition, &resolved, &r.ResolvedBy, &r.Resolution)
	if err != nil {
		return ActivationRecord{}, err
	}
	r.Deadline = storedTime(deadline)
	r.ActivatedAt = storedTime(activated)
	r.ResolvedAt = optionalTime(resolved)
	return r, nil
}
