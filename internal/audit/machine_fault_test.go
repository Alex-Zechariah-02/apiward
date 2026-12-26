//go:build faultinject

// The state machine of the log with what only a build with fault points can do: a
// disk that is full inside the active file, and one that fails a sync.

package audit

import (
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// What the machine checks holds with each fault point as well.
func TestLogMachineFaults(t *testing.T) {
	// Serial: the fault points read the process environment.
	for _, point := range []string{"audit-full", "audit-full-reserve", "audit-full-evict-reserve", "audit-sync"} {
		t.Run(point, func(t *testing.T) {
			armed := filepath.Join(t.TempDir(), "armed")
			t.Setenv("GATEWAY_FAULT", point)
			t.Setenv("GATEWAY_FAULT_ARMED", armed)
			machine(t, []string{"audit"}, true, func(r *rig) map[string]func(*rapid.T) {
				r.armed = armed
				return r.steps()
			})
		})
	}
}
