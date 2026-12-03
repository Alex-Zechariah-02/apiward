// Bootstrap mode without a base loads; bootstrap mode holding one is refused.

package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bootstrap(t *testing.T) *DB {
	t.Helper()
	now := time.Now().UTC()
	path := filepath.Join(t.TempDir(), "bootstrap.db")
	st, err := CreateStore(t.Context(), path, strings.Repeat("a", 32),
		Enrolment{Name: "root", Secret: strings.Repeat("b", 64), Permissions: PermAll, ExpiresAt: now.Add(time.Hour)},
		TransitionRecord{ID: "install-1", Kind: "operator.install", Actor: "operator:test", Target: "root", Digest: "operator"},
		now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return st
}

func TestLoadRefusesBootstrapWithBase(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	control := bootstrap(t)
	if _, err := control.Load(ctx); err != nil {
		t.Fatalf("untouched bootstrap store: %v", err)
	}

	damaged := bootstrap(t)
	document := []byte(`{"schema_version":4,"profile":"core"}`)
	now := time.Now().UnixMilli()
	if _, err := damaged.db.ExecContext(ctx, `
		INSERT INTO revision (id, origin, document, checksum, actor, created_at)
		VALUES (1, 'genesis', ?, ?, 'operator:test', ?)`,
		document, DocumentChecksum(document), now); err != nil {
		t.Fatal(err)
	}
	if _, err := damaged.db.ExecContext(ctx, `UPDATE base SET confirmed = 1 WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := damaged.Load(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("bootstrap store with a confirmed base: %v", err)
	}
}
