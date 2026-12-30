//go:build faultinject

// The record that names a replaced file comes before the loss count, and takes the
// failed batch out of the log.
package audit

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLossBeforeRecovery(t *testing.T) {
	// Serial: fault injection changes the process environment.
	a := recoveryLog(t)
	a.boot = NewRequestID()[:16]
	a.lost.Add(2)
	a.replaced = time.Now()
	t.Setenv("GATEWAY_FAULT", "audit-sync")
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch); !errors.Is(err, errDown) {
		t.Fatal(err)
	}
	t.Setenv("GATEWAY_FAULT", "")
	a.replace()
	if err := a.writeBatch([]*auditEntry{recoveryEntry(a, RequestAdmitted, "")}, internalBatch); err != nil {
		t.Fatal(err)
	}
	data := readBytes(t, a.path)
	x := NewExclusions(a.path)
	if _, err := x.Startup(bytes.NewReader(data), filepath.Base(a.path)); err != nil {
		t.Fatal(err)
	}
	events := records(t, a.path)
	if len(events) != 3 || events[0].Kind != KindRecovered || events[0].File == "" || events[1].Kind != KindLoss || events[1].Lost != 2 {
		t.Fatalf("want the recovery, then the loss of 2 with the next record: %s", data)
	}
	name := events[0].File
	suspect := readBytes(t, filepath.Join(filepath.Dir(a.path), name))
	b, err := NewBatchReader(bytes.NewReader(suspect), name, Link{}, x).Next()
	if err != nil || b.State != BatchExcluded {
		t.Fatalf("failed sync: %v, %v", b, err)
	}
}
