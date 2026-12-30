// Policy decoding problems name the member that caused them.

package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/module"
)

func TestUnknownFieldNamed(t *testing.T) {
	head := `{"schema_version":4,"profile":"core"`
	for _, tc := range []struct{ name, document, field string }{
		{"unknown member", head + `,"extra":1}`, "extra"},
		{"case variant", head + `,"Profile":"core"}`, "Profile"},
		{"nested member", head + `,"upstreams":[{"id":"a","dial":"127.0.0.1:1","weight":2}]}`, "weight"},
	} {
		_, err := DecodePolicy([]byte(tc.document), Limits{})
		var problem *PolicyError
		if !errors.As(err, &problem) || problem.Code != "UNKNOWN_FIELD" || problem.Field != tc.field {
			t.Errorf("%s: %v, want UNKNOWN_FIELD naming %q", tc.name, err, tc.field)
		}
	}
}

// settingsProbe is a module whose settings are any JSON object.
type settingsProbe struct{}

func (settingsProbe) Info() module.Info {
	return module.Info{ID: "probe_settings", Phase: module.Validate, Version: "1.0.0"}
}

func (settingsProbe) Compile(module.Operation, json.RawMessage) (module.Check, error) {
	return nil, nil
}

// A module's settings belong to the module: their member names are not
// held to the policy's lower-case rule, as a schema's are not, while
// repeated names are still refused and the operation's own members still
// follow the rule.
func TestModuleSettingNames(t *testing.T) {
	reg, err := module.NewRegistry(settingsProbe{})
	if err != nil {
		t.Fatal(err)
	}
	operation := `{"id":"o","api":"a","method":"GET","target":"/o","access":"allow","auth":"none",%s}`
	document := func(member string) []byte {
		return []byte(`{"schema_version":4,"profile":"core","operations":[` + fmt.Sprintf(operation, member) + `]}`)
	}
	settings := `{"maxItems":2,"$ref":"#/x","x-Tag":{"Inner":true}}`
	p, err := DecodePolicyWith(document(`"probe_settings":`+settings), Limits{}, reg)
	if err != nil {
		t.Fatalf("module settings refused: %v", err)
	}
	if got := string(p.Operations[0].Modules["probe_settings"]); got != settings {
		t.Fatalf("module settings stored %s, want %s", got, settings)
	}
	for name, member := range map[string]string{
		"repeated setting":      `"probe_settings":{"maxItems":1,"maxItems":2}`,
		"operation member case": `"probe_settings":{},"Extra":1`,
	} {
		if _, err := DecodePolicyWith(document(member), Limits{}, reg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A request body holds the policy one level down: a module's settings have names of
// their own there too, and nothing else has.
func TestDecodeStrictWithReadsModuleSettings(t *testing.T) {
	reg, err := module.NewRegistry(settingsProbe{})
	if err != nil {
		t.Fatal(err)
	}
	for body, accepted := range map[string]bool{
		`{"policy":{"operations":[{"probe_settings":{"maxItems":1,"$ref":"a"}}]}}`:   true,
		`{"policy":{"operations":[{"probe_settings":{"maxItems":1,"maxItems":2}}]}}`: false,
		`{"policy":{"operations":[{"probe_settings":{},"Extra":1}]}}`:                false,
		`{"policy":{"probe_settings":{"maxItems":1}}}`:                               false,
		`{"change":{"operations":[{"probe_settings":{"maxItems":1}}]}}`:              false,
	} {
		var value map[string]json.RawMessage
		if err := DecodeStrictWith([]byte(body), &value, reg); (err == nil) != accepted {
			t.Errorf("%s: %v, want it accepted: %t", body, err, accepted)
		}
		if err := DecodeStrict([]byte(body), &value); err == nil {
			t.Errorf("%s: accepted without the module", body)
		}
	}
}

// Every strict decode refuses a repeated member, which encoding/json would
// silently resolve to its last value.
func TestDecodeStrictRefusesRepeatedMembers(t *testing.T) {
	var value struct {
		File string `json:"f"`
	}
	if err := DecodeStrict([]byte(`{"f":"a","f":"b"}`), &value); err == nil {
		t.Fatalf("a repeated member decoded to %q, want a refusal", value.File)
	}
	if err := DecodeStrict([]byte(`{"f":"a"}`), &value); err != nil || value.File != "a" {
		t.Fatalf("a plain member: %q, %v", value.File, err)
	}
}
