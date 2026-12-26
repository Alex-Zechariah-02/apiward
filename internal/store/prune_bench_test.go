// Benchmarks for history pruning at 10,001 revisions: surplus pruning
// (keep=1000, hitting the bounded maxPruned step) and steady-state pruning
// (keep=10000, one surplus revision per commit).

package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func seedPruneBench(b *testing.B, total int) *DB {
	b.Helper()
	ctx, now := context.Background(), time.Now().UTC()
	path := filepath.Join(b.TempDir(), "prune-bench.db")
	s, err := CreateStore(ctx, path, strings.Repeat("d", 32),
		Enrolment{Name: "admin", Secret: strings.Repeat("e", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "op", Target: "admin", Digest: "d"},
		now)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := s.Close(); err != nil {
			b.Logf("close bench db: %v", err)
		}
	})
	doc := []byte(`{"pad":"` + strings.Repeat("x", 1000) + `"}`)
	checksum := DocumentChecksum(doc)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		b.Fatal(err)
	}
	for i := 1; i <= total; i++ {
		ts := now.Add(time.Duration(i) * time.Millisecond).UnixMilli()
		var parent any
		if i > 1 {
			parent = i - 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO revision (id, parent, origin, document, checksum, actor, created_at) VALUES (?, ?, 'publish', ?, ?, 'admin', ?)`, i, parent, doc, checksum, ts); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, result_revision, committed_at, audited_at) VALUES (?, 'policy.publish', 'admin', 't', 'd', 'committed', '', ?, ?, ?)`, fmt.Sprintf("t-%d", i), i, ts, ts); err != nil {
			b.Fatal(err)
		}
	}
	// Seed realistic auxiliary history rows across candidate, activation, override and control_result.
	for i := 2; i <= 201; i++ {
		ts := now.Add(time.Duration(i) * time.Millisecond).UnixMilli()
		if _, err := tx.ExecContext(ctx, `INSERT INTO candidate (id, parent, document, checksum, deny_all, status, actor, created_at) VALUES (?, ?, ?, ?, 0, 'established', 'admin', ?)`, i, i-1, doc, checksum, ts); err != nil {
			b.Fatal(err)
		}
		resID := fmt.Sprintf("act-res-%d", i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at) VALUES (?, 'cpa.confirm', 'admin', 't', 'd', 'committed', '', ?, ?)`, resID, ts, ts); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO activation (revision, candidate, rollback_target, deadline, activated_at, actor, disposition, resolved_at, resolved_by, resolution) VALUES (?, ?, ?, ?, ?, 'admin', 'confirmed', ?, 'admin', ?)`, i, i, i-1, ts+60000, ts, ts+1000, resID); err != nil {
			b.Fatal(err)
		}
		ovCreate := fmt.Sprintf("ov-create-%d", i)
		ovEnd := fmt.Sprintf("ov-end-%d", i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at) VALUES (?, 'tpo.create', 'admin', 't', 'd', 'committed', '', ?, ?)`, ovCreate, ts, ts); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at) VALUES (?, 'tpo.revoke', 'admin', 't', 'd', 'committed', '', ?, ?)`, ovEnd, ts+500, ts+500); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO override (id, type, control, operation, target, base, created_at, expires_at, actor, creation, status, resolved_at, resolved_by, resolution) VALUES (?, 'containment', 'operation', 'read', 'operation:read', ?, ?, ?, 'admin', ?, 'revoked', ?, 'admin', ?)`, i, i, ts, ts+60000, ovCreate, ts+500, ovEnd); err != nil {
			b.Fatal(err)
		}
		ctrlID := fmt.Sprintf("ctrl-%d", i)
		if _, err := tx.ExecContext(ctx, `INSERT INTO transition (id, kind, actor, target, digest, outcome, reason, committed_at, audited_at) VALUES (?, 'account.block', 'admin', 't', 'd', 'committed', '', ?, ?)`, ctrlID, ts, ts); err != nil {
			b.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO control_result (transition, body) VALUES (?, ?)`, ctrlID, []byte(`{}`)); err != nil {
			b.Fatal(err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE base SET confirmed = ? WHERE id = 1`, total); err != nil {
		b.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return s
}

func BenchmarkPrune10k(b *testing.B) {
	s := seedPruneBench(b, 10001)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		keep int
	}{
		{"SurplusKeep1000", 1000},
		{"SteadyKeep10000", 10000},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				tx, err := s.db.BeginTx(ctx, nil)
				if err != nil {
					b.Fatal(err)
				}
				deleted, err := prune(ctx, tx, tc.keep)
				if err != nil {
					if rbErr := tx.Rollback(); rbErr != nil {
						b.Logf("rollback after error: %v", rbErr)
					}
					b.Fatal(err)
				}
				if !deleted {
					if rbErr := tx.Rollback(); rbErr != nil {
						b.Logf("rollback after empty prune: %v", rbErr)
					}
					b.Fatal("expected prune to delete rows")
				}
				if err := tx.Rollback(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
