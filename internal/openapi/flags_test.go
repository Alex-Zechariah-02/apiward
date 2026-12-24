// Command-line flags: the values a switch accepts, and usage texts that name every flag.

package openapi

import (
	"errors"
	"maps"
	"regexp"
	"slices"
	"testing"
)

// TestSwitchValues reads a switch as Go's flag package reads a boolean flag.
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

// A usage text names every flag its command accepts, an optional one in
// brackets, and no other.
func TestUsageMatchesFlags(t *testing.T) {
	t.Parallel()
	flags := regexp.MustCompile(`(\[?)--([a-z-]+)`)
	for name, c := range commands() {
		var required, optional []string
		for _, match := range flags.FindAllStringSubmatch(c.usage, -1) {
			if match[1] == "" {
				required = append(required, match[2])
			} else {
				optional = append(optional, match[2])
			}
		}
		accepted := slices.Concat(slices.Collect(maps.Keys(c.optional)), c.switches)
		if !slices.Equal(slices.Sorted(slices.Values(required)), slices.Sorted(slices.Values(c.required))) {
			t.Errorf("%s: usage requires %v, the command %v", name, required, c.required)
		}
		if !slices.Equal(slices.Sorted(slices.Values(optional)), slices.Sorted(slices.Values(accepted))) {
			t.Errorf("%s: usage offers %v, the command %v", name, optional, accepted)
		}
	}
}
