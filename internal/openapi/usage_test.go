// Each policy command's usage names exactly the options the command takes.

package openapi

import (
	"maps"
	"regexp"
	"slices"
	"testing"
)

func TestUsageNamesTheOptions(t *testing.T) {
	t.Parallel()
	option := regexp.MustCompile("--([a-z-]+)")
	for name, c := range commands() {
		taken := slices.Concat(c.required, slices.Collect(maps.Keys(c.optional)), c.switches)
		var named []string
		for _, match := range option.FindAllStringSubmatch(c.usage, -1) {
			named = append(named, match[1])
		}
		slices.Sort(taken)
		slices.Sort(named)
		if !slices.Equal(named, taken) {
			t.Errorf("%s: the usage names %v, the command takes %v", name, named, taken)
		}
	}
}
