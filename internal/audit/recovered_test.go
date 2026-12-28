// The forms of audit.recovered: each constructor's record is read back as its
// own form, and a lookup of transitions trusts no record that a form voids.

package audit

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

func TestRecoveredFormsSurviveStorage(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		event Event
		want  recovery
	}{
		"torn":        {tornRecord("audit.log", 7), recoveryTorn},
		"space":       {spaceRecord(), recoverySpace},
		"sync":        {replacedRecord(reasonSync, "audit.log.1", 7), recoveryReplaced},
		"rotation":    {replacedRecord(reasonRotation, "audit.log.1", 7), recoveryReplaced},
		"other kind":  {Event{Kind: KindRotated, File: "audit.log.1"}, recoveryNone},
		"no contents": {Event{Kind: KindRecovered}, recoveryNone},
	} {
		var stored Event
		if err := json.Unmarshal(appendRecord(nil, &tc.event), &stored); err != nil {
			t.Fatal(err)
		}
		if got := recoveryOf(stored.Kind, stored.File, stored.Reason); got != tc.want || stored.Offset != tc.event.Offset {
			t.Errorf("%s: form %d at %d, want %d at %d", name, got, stored.Offset, tc.want, tc.event.Offset)
		}
	}
}

// A transition event counts only when it was synced: neither one on a torn
// line nor one after the synced end of a replaced file does.
func TestTransitionsIgnoreVoidedRecords(t *testing.T) {
	t.Parallel()
	const kind = "policy.applied"
	now := time.Now().UTC()
	first := Event{Schema: 8, ID: "e-1", Kind: kind, Transition: "synced", Time: now}
	second := Event{Schema: 8, ID: "e-2", Kind: kind, Transition: "voided", Time: now}
	end := int64(len(appendRecord(nil, &first))) + 1
	for name, void := range map[string]func(file string) Event{
		"torn": func(file string) Event {
			e := tornRecord(file, end)
			e.Time = now
			return e
		},
		"replaced": func(file string) Event {
			e := replacedRecord(reasonSync, file, end)
			e.Time = now
			return e
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "audit.log")
			if name == "replaced" {
				seedEvents(t, path+".1", first, second)
				seedEvents(t, path, void(filepath.Base(path+".1")))
			} else {
				seedEvents(t, path, first, second, void(filepath.Base(path)))
			}
			log := OpenAudit(path, Settings{MaxBytes: DefaultAuditBytes, MaxFiles: DefaultAuditFiles, Append: true})
			t.Cleanup(func() {
				if err := log.Close(context.Background()); err != nil {
					t.Error(err)
				}
			})
			got, err := log.FindTransitions(t.Context(), map[string]TransitionMatch{"synced": {Kind: kind}, "voided": {Kind: kind}})
			if err != nil || got["synced"] != TraceFound || got["voided"] != TraceAbsent {
				t.Fatalf("traces %v (%v), want the synced event found and the voided one absent", got, err)
			}
		})
	}
}
