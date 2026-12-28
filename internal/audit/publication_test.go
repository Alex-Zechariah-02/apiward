// What a synced batch settles in the log besides the end of its file.

package audit

import (
	"testing"
	"time"
)

// The batch that saves startup work or a recovery record leaves nothing of it
// owed once it is published.
func TestPublicationSettlesRecovery(t *testing.T) {
	t.Parallel()
	a := recoveryLog(t)
	last := recoveryEntry(a, "audit.reconciled", "")
	a.startup = []*auditEntry{recoveryEntry(a, RequestUnknown, ""), last}
	if err := a.writeBatch(a.startup[:1], startupBatch); err != nil {
		t.Fatal(err)
	}
	if len(a.startup) != 1 || a.startup[0] != last {
		t.Errorf("%d startup records owed after the first was saved, want the last one", len(a.startup))
	}
	a.downSince, a.downReason, a.suspect, a.suspectEnd = time.Now(), reasonSync, "audit-1.log", 1
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, KindRecovered, "audit-1.log")}, recoveryBatch); err != nil {
		t.Fatal(err)
	}
	if a.Recoveries() != 1 || !a.downSince.IsZero() || a.downReason != "" || a.suspect != "" || a.suspectEnd != 0 {
		t.Errorf("after the recovery record was saved: %d recoveries, reason %q, suspect %q", a.Recoveries(), a.downReason, a.suspect)
	}
}
