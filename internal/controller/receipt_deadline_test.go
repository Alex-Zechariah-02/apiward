// Publication receipts of changes whose request deadline ends after commit.

package controller

import (
	"context"
	"database/sql"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// expiresWhen is a context whose deadline passes once ended reports true.
type expiresWhen struct {
	context.Context
	ended func() bool
}

func (e expiresWhen) Done() <-chan struct{} {
	if e.ended() {
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	return e.Context.Done()
}

func (e expiresWhen) Err() error {
	if e.ended() {
		return context.DeadlineExceeded
	}
	return e.Context.Err()
}

// A change in force has its publication receipt even when the request's
// deadline passes right after the swap, like its audit receipt; without it
// the change counts as unpublished until a restart reconciles it.
func TestPublicationReceiptOutlivesRequestDeadline(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{Administrator: "root"})
	c := e.own(e.controllerConfig())
	const reason = "receipt deadline test"
	request := struct {
		Reason string `json:"reason"`
	}{reason}
	digest, err := store.Digest("account.block", "cust-501", sql.NullInt64{}, request)
	if err != nil {
		t.Fatal(err)
	}
	block := store.TransitionRecord{ID: "admin:root:receipt-deadline-01", Kind: "account.block", Actor: "root", Target: "cust-501", Digest: digest}
	inForce := func() bool {
		_, found := c.Blocked().Find("cust-501")
		return found
	}
	c.Block(expiresWhen{Context: t.Context(), ended: inForce}, block, reason)
	if !inForce() {
		t.Fatal("the block was not put in force")
	}
	unpublished, err := c.store.Unpublished(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(unpublished, block.ID) {
		t.Errorf("the block is in force but has no publication receipt: unpublished %v", unpublished)
	}
}
