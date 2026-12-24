// The published values of the rule set that every advice answer names.

package monitor

import (
	"testing"
	"time"
)

// A changed value is a new rule set: name it in AdviceRules, then change this
// table.
func TestRuleSetValues(t *testing.T) {
	t.Parallel()
	if AdviceRules != "checks-0.8" {
		t.Fatalf("rule set %q has no table of values here", AdviceRules)
	}
	for name, value := range map[string]struct{ got, want any }{
		"CertWarnDays":      {CertWarnDays, 14 * 24 * time.Hour},
		"CertCriticalDays":  {CertCriticalDays, 3 * 24 * time.Hour},
		"FillingTime":       {FillingTime, time.Hour},
		"NearlyFullTime":    {NearlyFullTime, 15 * time.Minute},
		"RateMinBytes":      {RateMinBytes, 1 << 20},
		"unusedMinSpan":     {unusedMinSpan, time.Hour},
		"unusedMinRequests": {unusedMinRequests, 500},
		"spikeWindow":       {spikeWindow, time.Minute},
		"spikeBaseline":     {spikeBaseline, 15 * time.Minute},
		"spikeMinRefusals":  {spikeMinRefusals, 20},
		"spikeFactor":       {spikeFactor, 3.0},
		"spikeLowShare":     {spikeLowShare, 0.5},
		"NearlyFull":        {NearlyFull, 0.9},
		"Filling":           {Filling, 0.7},
		"WaitingFiles":      {WaitingFiles, 2},
	} {
		if value.got != value.want {
			t.Errorf("%s of %s is %v, want %v", name, AdviceRules, value.got, value.want)
		}
	}
}
