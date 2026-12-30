// A log in refuse mode whose disk ran out of space while its folder was full too: the
// recovery needs the room that only the archiver's receipts make.

package audit

import (
	"errors"
	"os"
	"slices"
	"testing"
)

// fullWithoutSpace is a log without a writer in both states at once.
func fullWithoutSpace(t *testing.T) *AuditLog {
	t.Helper()
	a := unrun(t)
	a.maxBytes, a.maxFiles, a.evict = 4<<10, 3, false
	var err error
	for err == nil {
		err = a.write([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, countedBatch)
	}
	if !errors.Is(err, errStorageFull) {
		t.Fatalf("filling the log: %v, want %v", err, errStorageFull)
	}
	if err := a.enterNoSpace(diskFullError()); !errors.Is(err, errNoSpace) {
		t.Fatal(err)
	}
	return a
}

func TestSpaceReturnsToAFullFolder(t *testing.T) {
	t.Parallel()
	for name, owed := range map[string][]string{"nothing owed": nil, "a record owed": {RequestUnknown}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			a := fullWithoutSpace(t)
			for _, kind := range owed {
				a.startup = append(a.startup, recoveryEntry(a, kind, ""))
			}
			a.retryHealth()
			if a.currentHealth() != healthFull {
				t.Fatalf("state %d with space on the disk and a full folder, want %d", a.currentHealth(), healthFull)
			}
			if err := a.write([]*auditEntry{recoveryEntry(a, RequestRejected, "")}, countedBatch); !errors.Is(err, errStorageFull) {
				t.Errorf("a request's record: %v, want %v", err, errStorageFull)
			}
			if err := a.writeMaintenance(recoveryEntry(a, KindArchived, "older.log")); err != nil {
				t.Fatalf("the receipt that empties the folder: %v", err)
			}
			for _, path := range rotated(t, a.path) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			a.retryHealth()
			if a.currentHealth() != healthWriting {
				t.Errorf("state %d with room in the folder, want %d", a.currentHealth(), healthWriting)
			}
			var kinds []string
			for _, e := range records(t, a.path) {
				if e.Kind != RequestRejected && e.Kind != KindRotated && e.Kind != KindLoss {
					kinds = append(kinds, e.Kind)
				}
			}
			if want := append(slices.Clone(owed), KindRecovered, KindArchived); !slices.Equal(kinds, want) {
				t.Errorf("the log holds %v, want %v", kinds, want)
			}
		})
	}
}
