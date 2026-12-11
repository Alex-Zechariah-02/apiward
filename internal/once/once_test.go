// A flag named twice is refused, and the first value stays.

package once

import (
	"flag"
	"io"
	"testing"
)

func TestFlagRefusesASecondValue(t *testing.T) {
	set := flag.NewFlagSet("test", flag.ContinueOnError)
	set.SetOutput(io.Discard)
	value := new(Flag)
	set.Var(value, "config", "")
	if err := set.Parse([]string{"-config", "a.json"}); err != nil || value.String() != "a.json" {
		t.Fatalf("one value: %q, %v", value, err)
	}
	if err := set.Parse([]string{"-config", "b.json"}); err == nil || value.String() != "a.json" {
		t.Fatalf("second value accepted: %q, %v", value, err)
	}
}

func TestFlagStringOnNil(t *testing.T) {
	t.Parallel()
	var value *Flag
	if got := value.String(); got != "" {
		t.Fatalf("nil flag: %q", got)
	}
}
