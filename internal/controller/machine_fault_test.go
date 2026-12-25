//go:build faultinject

// The state machines with what only a build with fault points can do: a
// security log that fails, a clock that steps, and deadlines without a timer.

package controller

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// step sets the wall clock forward or back.
func (r *rig) step(offset string) func(*rapid.T) {
	return func(t *rapid.T) {
		if r.fault != healthy || r.c.Current() == nil {
			t.Skip("the gateway serves no policy")
		}
		r.wall = rapid.SampledFrom([]time.Duration{0, time.Second, time.Minute, time.Hour, -time.Hour}).Draw(t, "clock")
		if err := os.WriteFile(offset, []byte(strconv.FormatInt(r.wall.Milliseconds(), 10)), 0o600); err != nil {
			t.Fatal(err)
		}
		r.ahead = max(0, r.wall, r.lead)
	}
}

// What the machines check holds with each fault point as well.
func TestMachineFaults(t *testing.T) {
	// Serial: the fault points read the process environment.
	for _, point := range []string{"audit-full", "audit-sync", "audit-fail-published", "no-deadline-timer"} {
		t.Run(point, func(t *testing.T) {
			dir := t.TempDir()
			armed, offset := filepath.Join(dir, "armed"), filepath.Join(dir, "offset")
			t.Setenv("GATEWAY_FAULT", point)
			t.Setenv("GATEWAY_WALL_OFFSET", offset)
			timers := point == "no-deadline-timer"
			if !timers {
				t.Setenv("GATEWAY_FAULT_ARMED", armed)
			}
			machine(t, func(r *rig) map[string]func(*rapid.T) {
				if err := os.WriteFile(offset, []byte("0"), 0o600); err != nil {
					t.Fatal(err)
				}
				r.moves = append(append(trialMoves(), ruleMoves()...), "activate", "confirm")
				r.late = timers
				faults := []trouble{refused, unreceipted}
				if !timers {
					r.armed = armed
					faults = []trouble{logless}
				}
				steps := r.common(faults...)
				steps["step"] = r.step(offset)
				return steps
			})
		})
	}
}
