// Registration rules and failure reasons.

package module

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

type named string

func (n named) Info() Info                                      { return Info{ID: string(n), Phase: Traffic} }
func (named) Compile(Operation, json.RawMessage) (Check, error) { return nil, nil }

// A build with an invalid, reserved or repeated module ID never starts.
func TestRegisterRefuses(t *testing.T) {
	inChild(t, "register-refusals", checkRegister)
}

// The registry answers with the identity Register checked: a module whose
// Info later changes, or panics, changes nothing any reader sees.
func TestRegisteredIdentityStays(t *testing.T) {
	inChild(t, "registered-identity", func(t *testing.T) {
		Register(shifting{calls: new(atomic.Int32)})
		want := Info{ID: "shifting", Phase: Traffic}
		for range 2 {
			if got := Registered(); len(got) != len(builtins())+1 || !slices.Contains(got, want) {
				t.Fatalf("registered: %v, want the built-ins and %v", got, want)
			}
			if got := Extensions(); len(got) != 1 || got[0].Info() != want {
				t.Fatalf("extensions answer %v, want %v", got[0].Info(), want)
			}
		}
	})
}

// shifting answers a valid identity once, a different one next, and then
// panics.
type shifting struct{ calls *atomic.Int32 }

func (s shifting) Info() Info {
	switch s.calls.Add(1) {
	case 1:
		return Info{ID: "shifting", Phase: Traffic}
	case 2:
		return Info{ID: "other", Phase: Validate}
	}
	panic("Info called again")
}

func (shifting) Compile(Operation, json.RawMessage) (Check, error) { return nil, nil }

// inChild runs check in a new test process, whose registry holds only the
// built-ins, and fails t when that process fails.
func inChild(t *testing.T, child string, check func(*testing.T)) {
	t.Helper()
	if flag.Arg(0) == child {
		check(t)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if deadline, ok := t.Deadline(); ok {
		bounded, cancel := context.WithDeadline(ctx, deadline)
		defer cancel()
		ctx = bounded
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^"+t.Name()+"$", "--", child)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("registration subprocess: %v\n%s", err, output)
	}
}

func checkRegister(t *testing.T) {
	t.Helper()
	Register(named("taken"))
	for _, id := range []string{"", "Upper", "has-dash", "target", "taken", "jwt"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("Register(%q) did not panic", id)
				}
			}()
			Register(named(id))
		}()
	}
	if got := Extensions(); len(got) != 1 || got[0].Info().ID != "taken" {
		t.Fatalf("extensions: %v", got)
	}
}

// A failure reason is recorded only when it is a short printable phrase.
func TestFailReason(t *testing.T) {
	for _, tc := range []struct{ reason, want string }{
		{"store unavailable", "store unavailable"},
		{strings.Repeat("r", maxReason), strings.Repeat("r", maxReason)},
		{"", "invalid failure reason"},
		{strings.Repeat("r", maxReason+1), "invalid failure reason"},
		{"line\nbreak", "invalid failure reason"},
		{"caf\xc3\xa9", "invalid failure reason"},
	} {
		if got := Fail(tc.reason); !got.Failed() || got.Reason() != tc.want {
			t.Errorf("Fail(%q): %q, want %q", tc.reason, got.Reason(), tc.want)
		}
	}
}
