// Stored millisecond times are read back in UTC wherever they are read, so
// one column never yields two zones.

package store_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestStoredTimesAreUTC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.db")
	provisional := storetest.Policy(false)
	storetest.Seed(t, path, storetest.Policy(false), storetest.Options{Provisional: &provisional, Deadline: time.Now().Add(time.Hour)})
	st, err := store.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a, err := st.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	pending := store.Enrolment{Name: "late", Secret: strings.Repeat("ab", 32), Permissions: store.PermRead, ExpiresAt: now.Add(time.Minute)}
	issue := store.TransitionRecord{ID: "operator:utc-test", Kind: "operator.enrol", Actor: "operator", Target: pending.Name, Digest: "test"}
	if err := st.IssueEnrolment(t.Context(), issue, pending, now); err != nil {
		t.Fatal(err)
	}
	e, found, err := st.Enrolment(t.Context(), pending.Secret)
	if err != nil || !found {
		t.Fatalf("enrolment: %v %v", found, err)
	}
	for name, at := range map[string]time.Time{"high water": a.HighWater, "deadline": a.Deadline, "enrolment expiry": e.ExpiresAt} {
		if at.Location() != time.UTC {
			t.Errorf("%s read in %v", name, at.Location())
		}
	}
}
