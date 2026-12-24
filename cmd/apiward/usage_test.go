// The usage of "audit verify" names exactly the options the command takes.

package main

import (
	"flag"
	"regexp"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gateway"
)

func TestVerifyUsageNamesTheOptions(t *testing.T) {
	t.Parallel()
	set, _ := verifyFlags()
	var taken, named []string
	set.VisitAll(func(f *flag.Flag) { taken = append(taken, f.Name) })
	for _, match := range regexp.MustCompile("--([a-z-]+)").FindAllStringSubmatch(gateway.VerifyUsage, -1) {
		named = append(named, match[1])
	}
	slices.Sort(named)
	if !slices.Equal(named, taken) {
		t.Fatalf("the usage names %v, the command takes %v", named, taken)
	}
}
