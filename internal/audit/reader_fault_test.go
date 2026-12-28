//go:build faultinject

// A loss count can precede recovery in the replacement's first batch.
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
	data := readBytes(t, a.path)
	x := NewExclusions(a.path)
	if _, err := x.Startup(bytes.NewReader(data), filepath.Base(a.path)); err != nil {
		t.Fatal(err)
	}
	events := records(t, a.path)
	var name string
	for i, e := range events {
		if e.Kind == KindRecovered && i > 0 && events[i-1].Kind == KindLoss {
			name = e.File
		}
	}
	if name == "" {
		t.Fatalf("missing recovery after loss: %s", data)
	}
	suspect := readBytes(t, filepath.Join(filepath.Dir(a.path), name))
	b, err := NewBatchReader(bytes.NewReader(suspect), name, Link{}, x).Next()
	if err != nil || b.State != BatchExcluded {
		t.Fatalf("failed sync: %v, %v", b, err)
	}
}
