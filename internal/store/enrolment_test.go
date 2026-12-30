// Issuing an enrolment removes the ones that ran out unused.

package store_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestIssueRemovesExpiredEnrolments(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "gateway.db")
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	issue := func(name string, expires, now time.Time) {
		t.Helper()
		e := store.Enrolment{Name: name, Secret: secretOf(name), Permissions: store.PermRead, ExpiresAt: expires}
		record := store.TransitionRecord{ID: "operator:enrol-" + name, Kind: "operator.enrol", Actor: "operator", Target: name, Digest: "test"}
		if err := st.IssueEnrolment(t.Context(), record, e, now); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now().Truncate(time.Millisecond)
	end := start.Add(time.Minute)
	issue("expired", end, start)
	issue("valid", end.Add(time.Millisecond), start)
	issue("next", end.Add(time.Minute), end)
	for name, want := range map[string]bool{"expired": false, "valid": true, "next": true} {
		if _, found, err := st.Enrolment(t.Context(), secretOf(name)); err != nil || found != want {
			t.Errorf("enrolment %q: stored %t, want %t (%v)", name, found, want, err)
		}
	}
}

// secretOf returns a stored secret hash that only name has.
func secretOf(name string) string {
	return strings.Repeat(string(name[0]), 64)
}
