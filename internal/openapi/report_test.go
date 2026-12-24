// Import report members: permits added, settings replaced, operations that
// need permissions, roles on public operations, the default limits named in
// a refusal, a numeric description version and a null body schema; the
// export's own answers; malformed request shapes refused as themselves.

package openapi

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestImportReportsGrants(t *testing.T) {
	options := testOptions()
	options.WithPermits = true
	options.Base.APIs[0].AllowAddresses = []string{"10.0.0.0/8"}
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"2.4"},"components":{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}},"paths":{
		"/orders":{"post":{"operationId":"create","security":[{"b":[]}],"x-apiward-roles":["clerk"]},
			"get":{"operationId":"list","security":[{"b":[]}],"x-apiward-roles":[]}},
		"/health":{"get":{"operationId":"health","security":[],"x-apiward-roles":["clerk"]}}}}`
	_, report, err := Import([]byte(spec), JSON, options)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(report.AddedPermits, []Permit{{Role: "clerk", Operation: "orders.create"}}) {
		t.Errorf("added permits %v", report.AddedPermits)
	}
	// An empty role list admits nobody, as no list does.
	if !slices.Equal(report.NeedsPermissions, []string{"orders.list"}) {
		t.Errorf("needs permissions %v", report.NeedsPermissions)
	}
	if !slices.Equal(report.ReplacedSettings, []string{"allow_addresses"}) {
		t.Errorf("replaced settings %v", report.ReplacedSettings)
	}
	if report.DescriptionVersion != "2.4" {
		t.Errorf("description version %q", report.DescriptionVersion)
	}
	// Roles on a public operation refuse that operation only, by its path.
	if len(report.Refused) != 1 || report.Refused[0].Path != "/health" || report.Refused[0].Code != CodeExtension {
		t.Errorf("refused %+v", report.Refused)
	}
}

// A result over a capacity limit names the limits the import checked
// against and how to check against the deployment's own.
func TestImportNamesDefaultLimits(t *testing.T) {
	var paths []string
	for n := range policy.DefaultOperations + 1 {
		paths = append(paths, fmt.Sprintf(`"/p%d":{"get":{"operationId":"p%d"}}`, n, n))
	}
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{` + strings.Join(paths, ",") + `}}`
	_, _, err := Import([]byte(spec), JSON, testOptions())
	limited, ok := errors.AsType[limitsError](err)
	invalid, isPolicy := errors.AsType[*policy.PolicyError](err)
	if !ok || !isPolicy || invalid.Code != policy.CodeLimitExceeded || invalid.Field != "operations" || limited.limits.Operations != policy.DefaultOperations {
		t.Fatalf("error %v", err)
	}
}

// A plain YAML number as info.version is reported as written, and a JSON body
// whose schema is null is refused as having no schema.
func TestImportVersionAndNullSchema(t *testing.T) {
	spec := "openapi: 3.1.0\ninfo:\n  title: t\n  version: 1.0\npaths:\n  /x:\n    post:\n      operationId: x\n      security: []\n" +
		"      requestBody:\n        content:\n          application/json:\n            schema:\n"
	_, report, err := Import([]byte(spec), YAML, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	if report.DescriptionVersion != "1.0" {
		t.Errorf("description version %q, want 1.0", report.DescriptionVersion)
	}
	if len(report.Refused) != 1 || report.Refused[0].Code != CodeSchemaMissing {
		t.Errorf("refused %+v, want one %s", report.Refused, CodeSchemaMissing)
	}
}

// Every exported operation lists the gateway's own refusals; the body limit
// is stated in words as well as in x-apiward-max-bytes.
func TestExportResponses(t *testing.T) {
	doc, _, _ := exported(t, policyFixture(t, "policy-shop.json"), ExportOptions{API: "shop"}, JSON)
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("paths is %T, not an object", doc["paths"])
	}
	bodies := 0
	for path, item := range paths {
		methods, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("%s path item is %T, not an object", path, item)
		}
		for method, raw := range methods {
			op, ok := raw.(map[string]any)
			if !ok {
				t.Fatalf("%s %s operation is %T, not an object", method, path, raw)
			}
			responses, ok := op["responses"].(map[string]any)
			if !ok {
				t.Fatalf("%s %s responses are %T, not an object", method, path, op["responses"])
			}
			want := []string{"default", "400", "403", "429", "500", "502", "503", "504"}
			security, ok := op["security"].([]any)
			if !ok {
				t.Fatalf("%s %s security is %T, not a list", method, path, op["security"])
			}
			if len(security) > 0 {
				want = append(want, "401")
			}
			if body, present := op["requestBody"].(map[string]any); present {
				bodies++
				want = append(want, "413", "415")
				text, ok := body["description"].(string)
				if !ok {
					t.Fatalf("%s %s body description is %T, not a string", method, path, body["description"])
				}
				if !strings.Contains(text, fmt.Sprint(op["x-apiward-max-bytes"])) {
					t.Errorf("%s %s body description %q", method, path, text)
				}
			}
			for _, code := range want {
				if responses[code] == nil {
					t.Errorf("%s %s has no %s response", method, path, code)
				}
			}
			if len(responses) != len(want) {
				t.Errorf("%s %s responses %v, want %v", method, path, responses, want)
			}
		}
	}
	if bodies == 0 {
		t.Fatal("the fixture exports no request body")
	}
}

// Mistyped security and parameter members are refused as malformed, never
// read as absent or empty shapes.
func TestImportRefusesMistypedRequestShapes(t *testing.T) {
	spec := func(components, security string) string {
		return fmt.Sprintf(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"components":%s,"paths":{"/x":{"get":{"operationId":"x","security":%s}}}}`, components, security)
	}
	schemes := `{"securitySchemes":{"b":{"type":"http","scheme":"bearer"}}}`
	for _, c := range []struct {
		name, document, code, want string
	}{
		{"components", spec(`[]`, `[{"b":[]}]`), CodeSecurity, "components member is not an object"},
		{"security schemes", spec(`{"securitySchemes":[]}`, `[{"b":[]}]`), CodeSecurity, "securitySchemes member is not an object"},
		{"requirement", spec(schemes, `[null]`), CodeSecurity, "security requirement must be an object"},
		{"scheme", spec(`{"securitySchemes":{"b":[]}}`, `[{"b":[]}]`), CodeSecurity, `security scheme "b" is not an object`},
		{"type", spec(`{"securitySchemes":{"b":{"type":1,"scheme":"bearer"}}}`, `[{"b":[]}]`), CodeSecurity, "needs a string type"},
		{"scheme value", spec(`{"securitySchemes":{"b":{"type":"http","scheme":1}}}`, `[{"b":[]}]`), CodeSecurity, "needs a string scheme"},
		{"parameter", `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"operationId":"x","parameters":[null]}}}}`, CodeKeyword, "parameter must be an object"},
	} {
		t.Run(c.name, func(t *testing.T) {
			report := imported(t, c.document, testOptions())
			if len(report.Refused) != 1 || report.Refused[0].Code != c.code || !strings.Contains(report.Refused[0].Message, c.want) {
				t.Fatalf("refused %+v, want one %s naming %q", report.Refused, c.code, c.want)
			}
		})
	}
}
