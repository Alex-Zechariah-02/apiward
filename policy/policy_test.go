// Offline checks decide as the gateway's request handler does, for a policy
// written with the package's vocabulary constants.

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/module"
)

func TestCheck(t *testing.T) {
	p := Policy{
		SchemaVersion: SchemaVersion,
		Profile:       ProfileCore,
		Upstreams:     []Upstream{{ID: "shop", Dial: "127.0.0.1:9000"}},
		APIs:          []API{{ID: "shop", Upstream: "shop"}},
		Operations: []Operation{
			{ID: "list-items", API: "shop", Method: "GET", Target: "/items/*", Access: AccessAllow, Auth: AuthNone,
				Rate: &RateRule{Algorithm: SlidingWindow, Count: 60, WindowSeconds: 60, Key: KeyClientAddress}},
			{ID: "add-item", API: "shop", Method: "POST", Target: "/items", Access: AccessAllow, Auth: AuthRequired,
				Rate: &RateRule{Algorithm: SlidingWindow, Count: 10, WindowSeconds: 60, Key: KeySubject}},
			{ID: "drop-items", API: "shop", Method: "DELETE", Target: "/items", Access: AccessDeny, Auth: AuthRequired},
		},
		Roles:   []Role{{ID: "staff"}},
		Permits: []Permit{{Role: "staff", Operation: "add-item"}},
	}
	allowed, err := Check(p, Request{Method: "GET", Path: "/items/42"})
	if err != nil || !allowed.Allowed || allowed.Forwarded != "/items/42" || allowed.Operation != "list-items" {
		t.Fatalf("public read: %+v, %v", allowed, err)
	}
	refused, err := Check(p, Request{Method: "POST", Path: "/items", Roles: []string{"guest"}})
	if err != nil || refused.Allowed || refused.Check != "role" || !slices.Contains(refused.NotChecked, "token") {
		t.Fatalf("write without the role: %+v, %v", refused, err)
	}
	granted, err := Check(p, Request{Method: "POST", Path: "/items", Roles: []string{"staff"}})
	if err != nil || !granted.Allowed {
		t.Fatalf("write with the role: %+v, %v", granted, err)
	}
	denied, err := Check(p, Request{Method: "DELETE", Path: "/items", Roles: []string{"staff"}})
	if err != nil || denied.Allowed {
		t.Fatalf("denied operation: %+v, %v", denied, err)
	}
	if _, err := Check(p, Request{Method: "GET", Path: "/items/%2e%2e"}); err == nil {
		t.Fatal("a path the handler refuses was checked")
	}
	p.SchemaVersion = LatestSchemaVersion + 1
	if _, err := Check(p, Request{Method: "GET", Path: "/items/42"}); !errors.As(err, new(*PolicyError)) {
		t.Fatalf("unsupported schema: %v", err)
	}
}

const probeID = "probe_settings"

// probe is a module whose presence makes its check part of the operation.
type probe struct{}

func (probe) Info() module.Info { return module.Info{ID: probeID, Phase: module.Validate} }

func (probe) Compile(_ module.Operation, raw json.RawMessage) (module.Check, error) {
	if raw == nil {
		return nil, nil
	}
	return pass{}, nil
}

type pass struct{}

func (pass) Check(context.Context, *module.Request) module.Result { return module.Pass() }

func TestDecodeAndCheckWithModules(t *testing.T) {
	registry, err := module.NewRegistry(probe{})
	if err != nil {
		t.Fatal(err)
	}
	settings := `{"max_items":2}`
	data := []byte(fmt.Sprintf(`{
		"schema_version": %d,
		"profile": "core",
		"upstreams": [{"id": "shop", "dial": "127.0.0.1:9000"}],
		"apis": [{"id": "shop", "upstream": "shop"}],
		"operations": [{
			"id": "list-items",
			"api": "shop",
			"method": "GET",
			"target": "/items/*",
			"access": "allow",
			"auth": "none",
			%q: %s
		}],
		"roles": [],
		"permits": []
	}`, SchemaVersion, probeID, settings))

	var problem *PolicyError
	if _, err := Decode(data); !errors.As(err, &problem) || problem.Code != "UNKNOWN_FIELD" || problem.Field != probeID {
		t.Fatalf("default decode: %v, want UNKNOWN_FIELD naming %s", err, probeID)
	}
	p, err := DecodeWith(data, registry)
	if err != nil {
		t.Fatalf("decode with the module: %v", err)
	}
	if got := string(p.Operations[0].Modules[probeID]); got != settings {
		t.Fatalf("module settings stored %s, want %s", got, settings)
	}

	request := Request{Method: "GET", Path: "/items/42"}
	if _, err := Check(p, request); !errors.As(err, &problem) || problem.Code != "UNKNOWN_FIELD" {
		t.Fatalf("default check: %v, want UNKNOWN_FIELD", err)
	}
	decision, err := CheckWith(p, request, registry)
	if err != nil || !decision.Allowed || decision.Operation != "list-items" || !slices.Equal(decision.NotChecked, []string{"address", "rate", "body", "modules"}) {
		t.Fatalf("check with the module: %+v, %v", decision, err)
	}
}
