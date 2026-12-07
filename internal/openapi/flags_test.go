// Command-line switches: the values each accepts and how they read.

package openapi

import (
	"errors"
	"slices"
	"testing"
)

// TestSwitchValues reads a switch as Go's flag package reads a boolean flag
// and refuses a value that is not one.
func TestSwitchValues(t *testing.T) {
	c := commands()["export-openapi"]
	base := []string{"--policy", "p", "--api", "a", "--out", "o", "--report", "r"}
	for _, tc := range []struct{ arg, want string }{
		{"--with-upstream", "true"},
		{"--with-upstream=true", "true"},
		{"--with-upstream=1", "true"},
		{"--with-upstream=TRUE", "true"},
		{"--with-upstream=false", "false"},
		{"--with-upstream=0", "false"},
	} {
		values, err := c.parse(slices.Concat(base, []string{tc.arg}))
		if err != nil || values["with-upstream"] != tc.want {
			t.Errorf("%s: value %q, error %v; want %q", tc.arg, values["with-upstream"], err, tc.want)
		}
	}
	if _, err := c.parse(slices.Concat(base, []string{"--with-upstream=yes"})); !errors.Is(err, errUsage) {
		t.Errorf("--with-upstream=yes: error %v, want a usage error", err)
	}
}
