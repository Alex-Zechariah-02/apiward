// Registration rules and failure reasons.

package module

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type named string

func (n named) Info() Info                                      { return Info{ID: string(n), Phase: Traffic} }
func (named) Compile(Operation, json.RawMessage) (Check, error) { return nil, nil }

type testModule struct{ info Info }

func (m testModule) Info() Info                                      { return m.info }
func (testModule) Compile(Operation, json.RawMessage) (Check, error) { return nil, nil }

type nilModule struct{ testModule }

// NewRegistry refuses invalid, reserved, built-in and repeated module IDs.
func TestRegisterRefuses(t *testing.T) {
	for _, tc := range []struct {
		name     string
		controls []Control
	}{
		{"empty id", []Control{named("")}},
		{"upper id", []Control{named("Upper")}},
		{"dash id", []Control{named("has-dash")}},
		{"reserved id", []Control{named("target")}},
		{"built-in id", []Control{named("jwt")}},
		{"repeated id", []Control{named("taken"), named("taken")}},
	} {
		if _, err := NewRegistry(tc.controls...); err == nil {
			t.Errorf("%s: NewRegistry accepted the registration", tc.name)
		}
	}
}

// NewRegistry validates once, snapshots and returns immutable sorted lists.
func TestNewRegistry(t *testing.T) {
	with := func(id string, phase Phase) Control {
		return testModule{info: Info{ID: id, Phase: phase}}
	}
	t.Run("valid", func(t *testing.T) {
		registry, err := NewRegistry(
			with("zed", Ingress),
			with("alpha", Validate),
			with("beta", Ingress),
		)
		if err != nil {
			t.Fatal(err)
		}
		got := registry.Registered()
		ids := make([]string, 0, len(got))
		for _, info := range got {
			if isBuiltin(info.ID) && info.Version != buildVersion() {
				t.Errorf("built-in %s version %q", info.ID, info.Version)
			}
			ids = append(ids, info.ID)
		}
		want := []string{"beta", "zed", "jwt", "rbac", "rate", "alpha", "body", "validation"}
		if !slices.Equal(ids, want) {
			t.Fatalf("registered IDs %v, want %v", ids, want)
		}
		ids = ids[:0]
		for _, control := range registry.Extensions() {
			ids = append(ids, control.Info().ID)
		}
		want = []string{"beta", "zed", "alpha"}
		if !slices.Equal(ids, want) {
			t.Fatalf("extension IDs %v, want %v", ids, want)
		}
		first := registry.Registered()[0].ID
		registry.Registered()[0].ID = "changed"
		if got := registry.Registered()[0].ID; got != first {
			t.Errorf("first registered ID %q, want %q", got, first)
		}
		controls := registry.Extensions()
		controls[0] = named("changed")
		if got := registry.Extensions()[0].Info().ID; got != "beta" {
			t.Errorf("extension ID %q, want beta", got)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			controls []Control
			want     string
		}{
			{"nil", []Control{nil}, "module: nil control"},
			{"typed nil", []Control{(*nilModule)(nil)}, "module: nil control"},
			{"empty id", []Control{with("", Traffic)}, "module: invalid ID \"\""},
			{"upper id", []Control{with("Upper", Traffic)}, "module: invalid ID \"Upper\""},
			{"dash id", []Control{with("has-dash", Traffic)}, "module: invalid ID \"has-dash\""},
			{"low phase", []Control{with("bad", 0)}, "module bad: invalid phase 0"},
			{"high phase", []Control{with("bad", Validate+1)}, "module bad: invalid phase 6"},
			{"duplicate", []Control{with("one", Traffic), with("one", Traffic)}, "module one: already registered"},
			{"built-in", []Control{with("jwt", Traffic)}, "module jwt: already registered"},
		} {
			if _, err := NewRegistry(tc.controls...); err == nil || err.Error() != tc.want {
				t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
			}
		}
		for _, id := range []string{
			memberID, memberAPI, memberMethod, memberTarget,
			memberAccess, memberAuth, memberHeaders, memberWhen,
		} {
			want := "module " + id + ": the ID names an operation member"
			if _, err := NewRegistry(with(id, Traffic)); err == nil || err.Error() != want {
				t.Errorf("reserved member %s: %v, want %q", id, err, want)
			}
		}
	})
	t.Run("snapshot", func(t *testing.T) {
		calls := new(atomic.Int32)
		registry, err := NewRegistry(shifting{calls: calls})
		if err != nil {
			t.Fatal(err)
		}
		want := Info{ID: "shifting", Phase: Traffic}
		for range 2 {
			if got := registry.Registered(); !slices.Contains(got, want) {
				t.Fatalf("registered %v without %v", got, want)
			}
			got := registry.Extensions()
			if len(got) != 1 || got[0].Info() != want {
				t.Fatalf("extensions %v, want %v", got, want)
			}
		}
		if calls.Load() != 1 {
			t.Errorf("Info calls %d, want 1", calls.Load())
		}
	})
	t.Run("nil receiver", func(t *testing.T) {
		var registry *Registry
		got := registry.Registered()
		if want := Default().Registered(); !slices.Equal(got, want) {
			t.Errorf("registered %v, want default %v", got, want)
		}
		if got := registry.Extensions(); len(got) != 0 {
			t.Errorf("extensions %v, want none", got)
		}
		before := Default().Registered()
		first := Default()
		custom, err := NewRegistry(named("custom"))
		if err != nil {
			t.Fatal(err)
		}
		*first = *custom
		if got := Default().Registered(); !slices.Equal(got, before) {
			t.Errorf("registered after overwrite %v, want default %v", got, before)
		}
	})
	t.Run("concurrent", func(t *testing.T) {
		registry, err := NewRegistry(with("concurrent", Traffic))
		if err != nil {
			t.Fatal(err)
		}
		var bad atomic.Int32
		var wait sync.WaitGroup
		for range 8 {
			wait.Add(1)
			go func() {
				defer wait.Done()
				for range 100 {
					if len(registry.Registered()) != len(builtins())+1 || len(registry.Extensions()) != 1 {
						bad.Add(1)
						return
					}
				}
			}()
		}
		wait.Wait()
		if bad.Load() != 0 {
			t.Errorf("%d concurrent reads failed", bad.Load())
		}
	})
}

// The registry answers with the identity NewRegistry checked: a module whose
// Info later changes, or panics, changes nothing any reader sees.
func TestRegisteredIdentityStays(t *testing.T) {
	registry, err := NewRegistry(shifting{calls: new(atomic.Int32)})
	if err != nil {
		t.Fatal(err)
	}
	want := Info{ID: "shifting", Phase: Traffic}
	for range 2 {
		if got := registry.Registered(); len(got) != len(builtins())+1 || !slices.Contains(got, want) {
			t.Fatalf("registered: %v, want the built-ins and %v", got, want)
		}
		if got := registry.Extensions(); len(got) != 1 || got[0].Info() != want {
			t.Fatalf("extensions answer %v, want %v", got, want)
		}
	}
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
