// Verify keeps the error its foreign-key read fails with, so a caller can
// match the cause, not only the refusal.

package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A failed PRAGMA foreign_keys read keeps its error in the chain Verify
// returns.
func TestVerifyKeepsReadError(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "gateway.db")
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{})
	db, err := store.Connect(t.Context(), path, "WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = store.Verify(ctx, db)
	if !errors.Is(err, store.ErrForeignKeys) || !errors.Is(err, context.Canceled) {
		t.Fatalf("verify with a cancelled context: %v", err)
	}
}
