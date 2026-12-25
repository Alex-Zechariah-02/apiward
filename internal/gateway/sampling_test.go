// The block and mutex samples last as long as the deployments that asked for
// them.

package gateway

import (
	"log/slog"
	"runtime"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

const hostRate = 7 // a host program's own mutex rate

// startProfiled runs a gateway with its own database.
func startProfiled(t *testing.T, profiling bool) *nativeGateway {
	t.Helper()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.Policy(e.A, false), gatewaytest.SeedOptions{})
	e.WriteConfig(gatewaytest.ConfigOptions{Admin: map[string]any{"admin_profiling": profiling}})
	settings, err := LoadSettings(e.Config)
	if err != nil {
		t.Fatal(err)
	}
	g, err := startNative(*settings.native, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// blocked counts the blocking events in the block profile.
func blocked() (events int64) {
	records := make([]runtime.BlockProfileRecord, 10_000)
	n, _ := runtime.BlockProfile(records)
	for _, record := range records[:min(n, len(records))] {
		events += record.Count
	}
	return events
}

// checkSampling compares the mutex rate with want, and whether a wait far
// longer than blockRate enters the block profile with blocks.
func checkSampling(t *testing.T, when string, want int, blocks bool) {
	t.Helper()
	if rate := runtime.SetMutexProfileFraction(-1); rate != want {
		t.Errorf("%s: mutex rate %d, want %d", when, rate, want)
	}
	before := blocked()
	<-time.After(20 * time.Millisecond)
	if sampled := blocked() > before; sampled != blocks {
		t.Errorf("%s: a wait was sampled: %v, want %v", when, sampled, blocks)
	}
}

// Serial: the sampling rates belong to the whole process.
func TestSamplingEndsWithTheDeployment(t *testing.T) {
	defer runtime.SetMutexProfileFraction(runtime.SetMutexProfileFraction(hostRate))
	for profiling, want := range map[bool]int{false: hostRate, true: mutexRate} {
		g := startProfiled(t, profiling)
		checkSampling(t, "running", want, profiling)
		if err := g.stop(); err != nil {
			t.Fatal(err)
		}
		checkSampling(t, "stopped", hostRate, false)
	}
}

// Serial: the sampling rates belong to the whole process.
func TestSamplingLastsForEveryDeployment(t *testing.T) {
	defer runtime.SetMutexProfileFraction(runtime.SetMutexProfileFraction(hostRate))
	first, second := startProfiled(t, true), startProfiled(t, true)
	if err := first.stop(); err != nil {
		t.Fatal(err)
	}
	checkSampling(t, "one of two stopped", mutexRate, true)
	if err := second.stop(); err != nil {
		t.Fatal(err)
	}
	checkSampling(t, "both stopped", hostRate, false)
}
