// What the harness hands its child processes: an environment without fault
// settings, and a block of ports that no other test package has.

package gatewaytest

import (
	"slices"
	"testing"
)

func TestChildEnvDropsFaultSettings(t *testing.T) {
	// Serial: t.Setenv changes the environment of the whole process.
	t.Setenv("GATEWAY_ANY_SETTING", "x")
	t.Setenv("FIXTURE_ANY_SETTING", "x")
	t.Setenv("OTHER_SETTING", "GATEWAY_")
	env := ChildEnv()
	for _, entry := range []string{"GATEWAY_ANY_SETTING=x", "FIXTURE_ANY_SETTING=x"} {
		if slices.Contains(env, entry) {
			t.Errorf("a child process inherits %s", entry)
		}
	}
	if !slices.Contains(env, "OTHER_SETTING=GATEWAY_") {
		t.Error("a child process lacks an unrelated setting")
	}
}

func TestPortBlocksAreSeparate(t *testing.T) {
	t.Parallel()
	next := MinPort
	for block := range blockCount {
		first, last := block.ports()
		if first != next || last < first {
			t.Errorf("block %d is %d-%d, want it to start at %d", block, first, last, next)
		}
		next = last + 1
	}
	if next != MaxPort+1 {
		t.Errorf("the blocks end at %d, want %d", next-1, MaxPort)
	}
}
