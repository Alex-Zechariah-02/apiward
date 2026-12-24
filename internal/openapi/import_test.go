// Mapping tests: every mapping row, every refusal code, the report format and exit codes.

package openapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// testBase holds an orders API to be replaced and an inventory API to keep.
func testBase() policy.Policy {
	return policy.Policy{
		SchemaVersion: policy.SchemaVersion,
		Profile:       policy.ProfileCore,
		Upstreams:     []policy.Upstream{{ID: "orders-svc", Dial: "127.0.0.1:9101"}, {ID: "stock-svc", Dial: "127.0.0.1:9102"}},
		APIs:          []policy.API{{ID: "orders", Upstream: "orders-svc"}, {ID: "inventory", Upstream: "stock-svc"}},
		Operations: []policy.Operation{
			{ID: "orders.old", API: "orders", Method: "GET", Target: "/old", Access: "allow", Auth: "required"},
			{ID: "inventory.list", API: "inventory", Method: "GET", Target: "/inventory", Access: "allow", Auth: "required"},
		},
		Roles:   []policy.Role{{ID: "customer"}},
		Permits: []policy.Permit{{Role: "customer", Operation: "orders.old"}, {Role: "customer", Operation: "inventory.list"}},
	}
}

func testOptions() Options {
	return Options{API: "orders", Upstream: "orders-svc", Base: testBase(), MaxBodyBytes: DefaultBodyBytes}
}

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func generic(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestImportOpenAPI(t *testing.T) {
	t.Run("orders report", func(t *testing.T) {
		_, report, err := Import(fixture(t, "orders.json"), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		want := generic(t, json.RawMessage(fixture(t, "orders.report.json")))
		if got := generic(t, report); !reflect.DeepEqual(got, want) {
			gotJSON, err := json.MarshalIndent(got, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			t.Fatalf("report differs; got:\n%s", gotJSON)
		}
		if report.Exit() != ExitPartial {
			t.Fatalf("exit %d, want %d", report.Exit(), ExitPartial)
		}
	})

	t.Run("onto an upstream URL", func(t *testing.T) {
		// A version 5 base reaching the API's upstream by URL maps the
		// description exactly as a base that dials it.
		options := testOptions()
		options.Base.SchemaVersion = policy.LatestSchemaVersion
		options.Base.Upstreams[0] = policy.Upstream{ID: "orders-svc", URL: "https://10.0.0.5:8443", TLS: "fetch"}
		_, report, err := Import(fixture(t, "orders.json"), JSON, options)
		if err != nil {
			t.Fatal(err)
		}
		_, dial, err := Import(fixture(t, "orders.json"), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		if got, want := generic(t, report), generic(t, dial); !reflect.DeepEqual(got, want) {
			gotJSON, err := json.MarshalIndent(got, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			t.Fatalf("report differs from the dial base's:\n%s", gotJSON)
		}
	})

	t.Run("orders policy", func(t *testing.T) {
		out, _, err := Import(fixture(t, "orders.json"), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		want := []struct{ id, method, target, auth, headers, body string }{
			{"inventory.list", "GET", "/inventory", "required", "", ""},
			{"orders.health", "GET", "/health", "none", "", ""},
			{"orders.listOrders", "GET", "/orders", "required",
				`{"type":"object","additionalProperties":true,"required":["X-Tenant"],"properties":{"X-Tenant":{"type":"string","maxLength":32}}}`, ""},
			{"orders.createOrder", "POST", "/orders", "required", "",
				`{"type":"object","additionalProperties":false,"required":["item","quantity"],"properties":{"item":{"type":"string","minLength":1,"maxLength":16},"quantity":{"type":"integer","minimum":1,"maximum":40},"note":{"type":["string","null"],"maxLength":200}}}`},
			{"orders.getOrder", "GET", "/orders/*", "required", "", ""},
			{"orders.updateOrder", "PATCH", "/orders/*", "required", "",
				`{"type":"object","additionalProperties":true,"properties":{"quantity":{"type":"integer","minimum":1,"maximum":40}}}`},
			{"orders.listStock", "GET", "/stock", "required", "", ""},
		}
		if len(out.Operations) != len(want) {
			t.Fatalf("got %d operations, want %d", len(out.Operations), len(want))
		}
		for i, w := range want {
			op := out.Operations[i]
			if op.ID != w.id || op.Method != w.method || op.Target != w.target || string(op.Auth) != w.auth || op.Access != "allow" || op.Rate != nil {
				t.Fatalf("operation %d = %+v, want %+v", i, op, w)
			}
			sameJSON(t, w.id+" headers", op.Headers, w.headers)
			if (op.Body == nil) != (w.body == "") {
				t.Fatalf("%s body = %v, want %q", w.id, op.Body, w.body)
			}
			if op.Body != nil {
				sameJSON(t, w.id+" body", op.Body.Schema, w.body)
				if op.Body.MaxBytes != DefaultBodyBytes {
					t.Fatalf("%s max_bytes %d", w.id, op.Body.MaxBytes)
				}
			}
		}
		wantAPIs := []policy.API{{ID: "inventory", Upstream: "stock-svc"}, {ID: "orders", Upstream: "orders-svc"}}
		wantPermits := []policy.Permit{{Role: "customer", Operation: "inventory.list"}}
		if !reflect.DeepEqual(out.APIs, wantAPIs) || !reflect.DeepEqual(out.Permits, wantPermits) {
			t.Fatalf("apis %+v permits %+v", out.APIs, out.Permits)
		}
		if !reflect.DeepEqual(out.Upstreams, testBase().Upstreams) || !reflect.DeepEqual(out.Roles, testBase().Roles) {
			t.Fatal("upstreams or roles changed")
		}
	})

	t.Run("refusal codes", func(t *testing.T) {
		_, report, err := Import(fixture(t, "refusals.json"), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		const body = "/requestBody/content/application~1json/schema"
		want := map[string][2]string{
			"GET /a/{x}":             {CodeTargetCollision, ""},
			"GET /a/{y}":             {CodeTargetCollision, ""},
			"GET /bad-id":            {CodeOperationID, ""},
			"GET /no-id":             {CodeOperationID, ""},
			"GET /dup1":              {CodeDuplicateID, ""},
			"GET /dup2":              {CodeDuplicateID, ""},
			"GET /apikey":            {CodeSecurity, ""},
			"GET /basic":             {CodeSecurity, ""},
			"GET /optional":          {CodeSecurity, ""},
			"GET /unknown-scheme":    {CodeSecurity, ""},
			"GET /typed-security":    {CodeSecurity, ""},
			"POST /form":             {CodeMediaType, ""},
			"POST /cycle":            {CodeCycle, "#/components/schemas/Tree/properties/child"},
			"POST /external":         {CodeExternalRef, "#/paths/~1external/post" + body},
			"POST /missing":          {CodeRefInvalid, "#/paths/~1missing/post" + body},
			"POST /format":           {CodeKeyword, "#/paths/~1format/post" + body + "/properties/email/format"},
			"POST /extra":            {CodeKeyword, "#/paths/~1extra/post" + body + "/additionalProperties"},
			"POST /sibling":          {CodeKeyword, "#/paths/~1sibling/post" + body + "/maxProperties"},
			"POST /fanout":           {CodeSchemaLimit, "#/components/schemas/Fan4/properties/p7"},
			"GET /count":             {CodeKeyword, "#/paths/~1count/get/parameters/0/schema"},
			"GET /content-header":    {CodeKeyword, "#/paths/~1content-header/get/parameters/0/content"},
			"POST /untyped":          {CodeCompiler, "body.schema.type"},
			"GET /both-schemes":      {CodeSecurity, ""},
			"POST /no-schema":        {CodeSchemaMissing, "#/paths/~1no-schema/post/requestBody/content/application~1json"},
			"GET /mistyped-required": {CodeKeyword, "#/paths/~1mistyped-required/get/parameters/0"},
			"GET /mistyped-in":       {CodeKeyword, "#/paths/~1mistyped-in/get/parameters/0"},
			"GET /parameters-object": {CodeKeyword, "#/paths/~1parameters-object/get/parameters"},
		}
		got := map[string][2]string{}
		for _, r := range report.Refused {
			got[r.Method+" "+r.Path] = [2]string{r.Code, r.Field}
			if r.Message == "" {
				t.Errorf("%s %s has no message", r.Method, r.Path)
			}
		}
		if len(report.Refused) != len(want) || !reflect.DeepEqual(got, want) {
			t.Fatalf("refused %d:\n got %v\nwant %v", len(report.Refused), got, want)
		}
		if len(report.Mapped)+len(report.Widened) != 0 || report.OperationsInSpec != len(want) {
			t.Fatalf("mapped %d widened %d in spec %d", len(report.Mapped), len(report.Widened), report.OperationsInSpec)
		}
		for _, r := range report.Refused {
			if r.Path == "/bad-id" && r.Suggestion != "list-orders" || r.Path == "/no-id" && r.Suggestion != "get-no-id" {
				t.Errorf("%s suggestion %q", r.Path, r.Suggestion)
			}
		}
	})

	t.Run("everything mapped", func(t *testing.T) {
		spec := `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"security":[{"bearer":[]}],
			"paths":{"/orders":{"get":{"operationId":"list"}}},
			"components":{"securitySchemes":{"bearer":{"type":"http","scheme":"Bearer"}}}}`
		_, report, err := Import([]byte(spec), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		if report.Exit() != ExitComplete || len(report.Mapped) != 1 || report.Mapped[0].Note != "" {
			t.Fatalf("exit %d, mapped %+v", report.Exit(), report.Mapped)
		}
	})

	t.Run("widened alone exits 2", func(t *testing.T) {
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/orders/{id}":{"get":{"operationId":"get"}}}}`
		_, report, err := Import([]byte(spec), JSON, testOptions())
		if err != nil {
			t.Fatal(err)
		}
		if report.Exit() != ExitPartial || len(report.Widened) != 1 || len(report.Refused) != 0 {
			t.Fatalf("exit %d, widened %+v", report.Exit(), report.Widened)
		}
	})

	t.Run("whole file refused", func(t *testing.T) {
		valid := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{}}`
		cases := []struct {
			name, spec string
			change     func(*Options)
			want       string
		}{
			{"swagger 2", `{"swagger":"2.0","paths":{}}`, nil, `unsupported openapi version "": 3.0.x or 3.1.x is required`},
			{"version 4", `{"openapi":"4.0.0","paths":{}}`, nil, `unsupported openapi version "4.0.0": 3.0.x or 3.1.x is required`},
			{"not an object", `[1]`, nil, "the description is not a JSON object"},
			{"malformed", `{"openapi":`, nil, "the description is not accepted: malformed_json"},
			{"duplicate member", `{"openapi":"3.1.0","openapi":"3.1.0"}`, nil, "the description is not accepted: duplicate_member"},
			{"info not object", `{"openapi":"3.1.0","info":[],"paths":{}}`, nil, "the info member is not an object"},
			{"too deep", `{"openapi":"3.1.0","x":` + strings.Repeat(`[`, policy.MaxJSONDepth) + strings.Repeat(`]`, policy.MaxJSONDepth) + `}`, nil, "the description is not accepted: limit_exceeded"},
			{"unknown upstream", valid, func(o *Options) { o.Upstream = "nowhere" }, `upstream "nowhere" is not in the base policy`},
			{"invalid api", valid, func(o *Options) { o.API = "bad api" }, `api "bad api" is not a valid identifier`},
			{"body limit", valid, func(o *Options) { o.MaxBodyBytes = policy.MaxBodyLimit + 1 }, fmt.Sprintf("max-body-bytes must be 1 to %d", policy.MaxBodyLimit)},
		}
		for _, c := range cases {
			options := testOptions()
			if c.change != nil {
				c.change(&options)
			}
			_, _, err := Import([]byte(c.spec), JSON, options)
			if err == nil || err.Error() != c.want {
				t.Errorf("%s: error %v, want %q", c.name, err, c.want)
			}
		}
	})
}

func TestImportRefusesMalformedScopes(t *testing.T) {
	for _, scopes := range []string{`"read"`, `[1]`} {
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}},"paths":{"/x":{"get":{"operationId":"x","security":[{"b":` + scopes + `}]}}}}`
		report := imported(t, spec, testOptions())
		if len(report.Refused) != 1 || report.Refused[0].Code != CodeSecurity {
			t.Errorf("scopes %s: refused %+v, want one %s", scopes, report.Refused, CodeSecurity)
		}
	}
}

func TestImportRefusesMistypedBodyRequired(t *testing.T) {
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/x":{"post":{"operationId":"x","security":[],"requestBody":{"required":"true","content":{"application/json":{"schema":{"type":"object"}}}}}}}}`
	report := imported(t, spec, testOptions())
	field := "#/paths/~1x/post/requestBody/required"
	if len(report.Refused) != 1 || report.Refused[0].Code != CodeKeyword || report.Refused[0].Field != field {
		t.Fatalf("refused %+v, want one %s at %s", report.Refused, CodeKeyword, field)
	}
}

func sameJSON(t *testing.T, name string, got json.RawMessage, want string) {
	t.Helper()
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("%s = %s, want none", name, got)
		}
		return
	}
	var g, w any
	gotDecoder := json.NewDecoder(bytes.NewReader(got))
	gotDecoder.UseNumber()
	wantDecoder := json.NewDecoder(strings.NewReader(want))
	wantDecoder.UseNumber()
	if gotDecoder.Decode(&g) != nil || wantDecoder.Decode(&w) != nil || !reflect.DeepEqual(g, w) {
		t.Fatalf("%s = %s, want %s", name, got, want)
	}
}
