// Policies and trust settings tests build: a protected route, an upstream
// binding, header keywords, a rate rule and an extra subject.

package gatewaytest

import (
	"encoding/json"

	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// ProtectedPolicy is the standard test policy with authentication required on
// /a/*, /a/item and /b/*: READER may read /a/* and /b/*, WRITER may read and
// write /a/*. GET /d stays a denied public operation.
func (e *Env) ProtectedPolicy() policy.Policy {
	p := e.Policy(e.A, true)
	for i := range p.Operations {
		if p.Operations[i].ID != "denied" {
			p.Operations[i].Auth = "required"
		}
	}
	p.Roles = []policy.Role{{ID: "READER"}, {ID: "WRITER"}}
	p.Permits = []policy.Permit{
		{Role: "READER", Operation: "read-a"},
		{Role: "WRITER", Operation: "read-a"},
		{Role: "WRITER", Operation: "write-a"},
		{Role: "READER", Operation: "read-b"},
	}
	return p
}

// Operation returns the operation of p with the ID id, to change in place. It
// panics when p has none.
func Operation(p *policy.Policy, id string) *policy.Operation {
	for i := range p.Operations {
		if p.Operations[i].ID == id {
			return &p.Operations[i]
		}
	}
	panic("the policy has no operation " + id)
}

// TestTrust trusts one issuer and audience with the single key issuertest.KeyID read
// from file.
func TestTrust(issuer, audience, file string) pipeline.TrustConfig {
	return pipeline.TrustConfig{Issuer: issuer, Audience: audience, Keys: []pipeline.VerificationKey{{Kid: issuertest.KeyID, PublicKeyFile: file}}}
}

// PolicyWithUpstream adds operation GET /z, served by its own upstream.
func (e *Env) PolicyWithUpstream(dial string) policy.Policy {
	p := e.Policy(e.A, false)
	p.Upstreams = append(p.Upstreams, policy.Upstream{ID: "Z", Dial: dial})
	p.APIs = append(p.APIs, policy.API{ID: "z", Upstream: "Z"})
	p.Operations = append(p.Operations, policy.Operation{ID: "read-z", API: "z", Method: "GET", Target: "/z", Access: "allow", Auth: "none"})
	return p
}

// WithSubject is the JSON document of p with s as its only subject.
func WithSubject(p policy.Policy, s issuertest.Subject) json.RawMessage {
	document := map[string]any{}
	if err := json.Unmarshal(MustJSON(p), &document); err != nil {
		panic(err)
	}
	document["subjects"] = []issuertest.Subject{s}
	return MustJSON(document)
}

// KeywordPolicy is the receiver test policy with a richer schema and header
// schema on POST /a/item, a header-only bodyless operation, and a large-body
// operation for decoder limits.
func (e *Env) KeywordPolicy() policy.Policy {
	p := e.Policy(e.A, false)
	for i := range p.Operations {
		if p.Operations[i].ID == "write-a" {
			// 1 KiB is room for the schema cases below; the gateway refuses more.
			p.Operations[i].Body = storetest.JSONBody(1024, `{"type":"object","additionalProperties":false,"required":["kind","count"],"properties":{`+
				`"kind":{"type":"string","enum":["alpha","beta"]},`+
				`"count":{"type":"integer","minimum":1,"maximum":5},`+
				`"note":{"type":["string","null"],"maxLength":8},`+
				`"meta":{"type":"object","additionalProperties":false,"properties":{"tag":{"type":"boolean"}}}}}`)
			// 8 to 64 characters is a typical key's range; a test sends 5 to be refused.
			p.Operations[i].Headers = json.RawMessage(`{"type":"object","additionalProperties":true,"required":["Idempotency-Key"],"properties":{` +
				`"Idempotency-Key":{"type":"string","minLength":8,"maxLength":64},"X-Mode":{"type":"string","enum":["safe","fast"]}}}`)
		}
	}
	p.Operations = append(p.Operations,
		policy.Operation{ID: "probe", API: "a", Method: "GET", Target: "/a/probe", Access: "allow", Auth: "none",
			Headers: json.RawMessage(`{"type":"object","additionalProperties":true,"required":["X-Probe"],"properties":{"X-Probe":{"type":"string","enum":["on"]}}}`)},
		policy.Operation{ID: "bulk", API: "a", Method: "POST", Target: "/a/bulk", Access: "allow", Auth: "none", Body: storetest.JSONBody(16000, storetest.AnyObject)},
	)
	return p
}
