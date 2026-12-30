// What the import reports instead of dropping silently: JSON beside other
// media types, roles read without --with-permits, unknown members, applied
// settings and a changed upstream; and what it refuses per operation: two
// spellings of one header, a non-string header, a non-JSON media type,
// a partial path template and a path outside the forward prefix.

package openapi

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

func TestImportWideningKeepsSignInNotes(t *testing.T) {
	for _, c := range []struct {
		name, security, note string
		auth                 policy.Auth
	}{
		{"default", "", "sign-in required by default", "required"},
		{"public", `, "security": []`, "public: consider a rate limit", "none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := `{"openapi": "3.1.0", "paths": {"/orders/{id}": {"get": {"operationId": "get"` + c.security + `}}}}`
			report := imported(t, spec, testOptions())
			if len(report.Widened) != 1 || report.Widened[0].Auth != c.auth || report.Exit() != ExitPartial {
				t.Fatalf("widened %+v, refused %+v, exit %d", report.Widened, report.Refused, report.Exit())
			}
			note := report.Widened[0].Note
			if !strings.Contains(note, "matches /orders/<anything>, including deeper paths") || !strings.Contains(note, c.note) {
				t.Fatalf("widened note lost path or sign-in information: %q", note)
			}
		})
	}
}

func TestImportReportsUnsupportedMediaTypeParameters(t *testing.T) {
	for _, c := range []struct {
		media string
		warn  bool
	}{
		{"application/json", false},
		{`Application/JSON; Charset="UTF-8"`, false},
		{"application/json; charset=latin1", true},
		{"application/json; profile=example", true},
		{"application/json; charset=UTF-8; profile=example", true},
	} {
		t.Run(c.media, func(t *testing.T) {
			spec := fmt.Sprintf(`{"openapi":"3.1.0","paths":{"/orders":{"post":{"operationId":"create",
				"requestBody":{"required":true,"content":{%q:{"schema":{"type":"object","additionalProperties":false}}}}}}}}`, c.media)
			report := imported(t, spec, testOptions())
			if len(report.Mapped) != 1 || len(report.Refused) != 0 {
				t.Fatalf("JSON body should map: mapped %+v, refused %+v", report.Mapped, report.Refused)
			}
			warned := slices.ContainsFunc(report.Changed, func(change Changed) bool {
				return change.Field == "body.media_type" && strings.Contains(change.Note, c.media) && strings.Contains(change.Note, "415")
			})
			if warned != c.warn || !c.warn && len(report.Changed) != 0 {
				t.Errorf("media type warning=%t, want %t; changed %+v", warned, c.warn, report.Changed)
			}
		})
	}
}

func imported(t *testing.T, spec string, options Options) *Report {
	t.Helper()
	_, report, err := Import([]byte(spec), JSON, options)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func refusedCode(report *Report, path string) string {
	for _, r := range report.Refused {
		if r.Path == path {
			return r.Code
		}
	}
	return ""
}

func TestImportReportsInsteadOfDropping(t *testing.T) {
	spec := `{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
		"x-apiward-forward": {"strip_prefix": "/orders"},
		"paths": {
			"/orders": {"post": {"operationId": "create", "x-apiward-roles": ["customer"], "requestbody": {},
				"requestBody": {"required": true, "content": {
					"application/json": {"schema": {"type": "object"}},
					"multipart/form-data": {"schema": {"type": "object"}}}}}},
			"/orders/list": {"GET": {"operationId": "shouted"}}
		}}`
	options := testOptions()
	options.Base.APIs[0].Upstream = "stock-svc"
	report := imported(t, spec, options)
	if len(report.Mapped) != 1 {
		t.Fatalf("mapped %+v, refused %+v", report.Mapped, report.Refused)
	}
	var fields []string
	for _, c := range report.Changed {
		fields = append(fields, c.Field)
	}
	if !slices.Contains(fields, "body.media_type") || !slices.Contains(fields, "x-apiward-roles") {
		t.Errorf("changed %+v", report.Changed)
	}
	if !slices.Contains(report.Ignored, "requestbody") || !slices.Contains(report.Ignored, "GET") {
		t.Errorf("ignored %v", report.Ignored)
	}
	if refusedCode(report, "/orders/list") != CodeMethod {
		t.Errorf("refused %+v", report.Refused)
	}
	if !slices.Equal(report.AppliedSettings, []string{"forward"}) || !slices.Contains(report.ReplacedSettings, "upstream") {
		t.Errorf("applied %v, replaced %v", report.AppliedSettings, report.ReplacedSettings)
	}
}

func TestImportRefusesPerOperation(t *testing.T) {
	spec := `{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
		"x-apiward-forward": {"strip_prefix": "/orders"},
		"paths": {
			"/orders/twice": {"get": {"operationId": "twice", "parameters": [
				{"name": "X-Probe", "in": "header", "schema": {"type": "string"}},
				{"name": "x-probe", "in": "header", "schema": {"type": "string"}}]}},
			"/orders/count": {"get": {"operationId": "count", "parameters": [
				{"name": "X-Count", "in": "header", "schema": {"type": "integer"}}]}},
			"/orders/form": {"post": {"operationId": "form", "requestBody": {"content": {"text/plain": {}}}}},
			"/orders/item{id}.json": {"get": {"operationId": "item"}},
			"/outside": {"get": {"operationId": "outside"}},
			"/orders/fine": {"get": {"operationId": "fine"}}
		}}`
	report := imported(t, spec, testOptions())
	for path, code := range map[string]string{"/orders/twice": CodeKeyword, "/orders/count": CodeKeyword,
		"/orders/form": CodeMediaType, "/orders/item{id}.json": CodePathTemplate, "/outside": CodeCompiler} {
		if got := refusedCode(report, path); got != code {
			t.Errorf("%s: refused %q, want %q", path, got, code)
		}
	}
	if len(report.Mapped) != 1 || report.Mapped[0].Path != "/orders/fine" {
		t.Errorf("mapped %+v", report.Mapped)
	}
	for _, r := range report.Refused {
		if r.Path == "/orders/count" && !strings.Contains(r.Message, "X-Count") {
			t.Errorf("the refusal does not name the parameter: %q", r.Message)
		}
	}
}

// With both outputs already present, the refusal always names the policy
// output: the files are created in a fixed order.
func TestWriteOrder(t *testing.T) {
	dir := t.TempDir()
	out, report := filepath.Join(dir, "out.json"), filepath.Join(dir, "report.json")
	for _, path := range []string{out, report} {
		if err := os.WriteFile(path, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		err := write(out, map[string]any{}, report, map[string]any{})
		if exists, ok := errors.AsType[existsError](err); !ok || exists.path != out {
			t.Fatalf("error %v, want one naming %s", err, out)
		}
	}
	kept, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(kept, []byte("keep")) {
		t.Fatal("an existing file changed")
	}
}

// An API name that leaves no room for an operation name gets the operation
// refused without a suggestion, since no valid operationId fits beside it.
func TestOperationIDWithoutRoom(t *testing.T) {
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"responses":{"200":{"description":"ok"}}}}}}`
	for _, api := range []string{strings.Repeat("a", 63), strings.Repeat("a", 64)} {
		options := testOptions()
		options.API = api
		report := imported(t, spec, options)
		if len(report.Refused) != 1 || report.Refused[0].Code != CodeOperationID || report.Refused[0].Suggestion != "" {
			t.Fatalf("API name of %d characters: refused %+v", len(api), report.Refused)
		}
	}
}

// A paths member that is not an object is refused, so a malformed
// description can never replace the API's operations with none; an absent
// one (OpenAPI 3.1 allows it) still imports.
func TestPathsMustBeAnObject(t *testing.T) {
	for _, paths := range []string{`[]`, `"x"`, `null`} {
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":` + paths + `}`
		if _, _, err := Import([]byte(spec), JSON, testOptions()); !errors.Is(err, errPaths) {
			t.Fatalf("paths %s: %v, want a refusal naming paths", paths, err)
		}
	}
	imported(t, `{"openapi":"3.1.0","info":{"title":"t","version":"1"}}`, testOptions())
}

// A responses member that is not an object cannot be scanned for links;
// refusing it keeps a malformed description from being read as none.
func TestImportRefusesMistypedResponses(t *testing.T) {
	spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/x":{"get":{"operationId":"x","responses":[]}}}}`
	report := imported(t, spec, testOptions())
	field := "#/paths/~1x/get/responses"
	if len(report.Refused) != 1 || report.Refused[0].Code != CodeRefInvalid || report.Refused[0].Field != field {
		t.Fatalf("refused %+v, want one %s at %s", report.Refused, CodeRefInvalid, field)
	}
}

// What a path item states beside $ref is never dropped in silence: an
// operation or a parameter there refuses the path, at each step of a chain,
// and servers are listed as ignored. A summary changes no check.
func TestImportRefusesPathItemMembersBesideReference(t *testing.T) {
	t.Parallel()
	spec := func(entry, first string) string {
		return `{"openapi":"3.1.0","components":{"pathItems":{"first":` + first + `,
			"last":{"get":{"operationId":"x","security":[]}}}},"paths":{"/x":` + entry + `}}`
	}
	const plain = `{"$ref":"#/components/pathItems/last"}`
	for member, value := range map[string]string{
		"post":       `{"operationId":"y","security":[]}`,
		"parameters": `[{"name":"X-Probe","in":"header","required":true,"schema":{"type":"string"}}]`,
		"Post":       `{}`,
	} {
		beside := `{"$ref":"#/components/pathItems/last","` + member + `":` + value + `}`
		for name, text := range map[string]string{
			"in the path":  spec(beside, plain),
			"in the chain": spec(`{"$ref":"#/components/pathItems/first"}`, beside),
		} {
			report := imported(t, text, testOptions())
			if refusedCode(report, "/x") != CodeKeyword || len(report.Mapped) != 0 {
				t.Errorf("%s %s: refused %+v, mapped %+v, want %s", member, name, report.Refused, report.Mapped, CodeKeyword)
			}
		}
	}
	harmless := `{"$ref":"#/components/pathItems/last","summary":"s","description":"d","x-note":1,"servers":[]}`
	report := imported(t, spec(harmless, plain), testOptions())
	if len(report.Mapped) != 1 || !slices.Contains(report.Ignored, "servers") {
		t.Errorf("summary and servers: refused %+v, ignored %v, want it mapped and servers ignored", report.Refused, report.Ignored)
	}
}

// A misspelt member of a parameter leaves its check out, and a policy has no word for
// "deprecated": the report names both.
func TestImportReportsParameterMembers(t *testing.T) {
	t.Parallel()
	const head = `{"openapi":"3.1.0","paths":{"/x":{"get":{"operationId":"x","security":[]`
	for name, tc := range map[string]struct {
		rest string
		want []string
	}{
		"misspelt":             {`,"parameters":[{"name":"X-Tenant","in":"header","requried":true,"schema":{"type":"string"},"x-note":1}]}}}}`, []string{"requried"}},
		"deprecated parameter": {`,"parameters":[{"name":"X-Tenant","in":"header","deprecated":true,"schema":{"type":"string"}}]}}}}`, []string{"deprecated"}},
		"deprecated operation": {`,"deprecated":true}}}}`, []string{"deprecated"}},
		"nothing to report": {`,"parameters":[{"name":"X-Tenant","in":"header","description":"d","required":true,"style":"simple","explode":false,` +
			`"example":"a","schema":{"type":"string"}}]}}}}`, []string{}},
	} {
		report := imported(t, head+tc.rest, testOptions())
		if len(report.Mapped) != 1 || !slices.Equal(report.Ignored, tc.want) {
			t.Errorf("%s: refused %+v and ignored %v, want it mapped and %v ignored", name, report.Refused, report.Ignored, tc.want)
		}
	}
}

// A path item may stand behind a chain of references up to a bound, which
// also ends a loop.
func TestReferenceChainBound(t *testing.T) {
	t.Parallel()
	chain := func(hops int, last string) string {
		items := []string{fmt.Sprintf(`"p%d":%s`, hops, last)}
		for n := 1; n < hops; n++ {
			items = append(items, fmt.Sprintf(`"p%d":{"$ref":"#/components/pathItems/p%d"}`, n, n+1))
		}
		return `{"openapi":"3.1.0","components":{"pathItems":{` + strings.Join(items, ",") + `}},"paths":{"/x":{"$ref":"#/components/pathItems/p1"}}}`
	}
	const item = `{"get":{"operationId":"x","security":[]}}`
	if report := imported(t, chain(maxHops, item), testOptions()); len(report.Mapped) != 1 {
		t.Errorf("%d references: refused %+v, want it mapped", maxHops, report.Refused)
	}
	for name, spec := range map[string]string{
		"one more": chain(maxHops+1, item),
		"loop":     chain(2, `{"$ref":"#/components/pathItems/p1"}`),
	} {
		if report := imported(t, spec, testOptions()); refusedCode(report, "/x") != CodeRefInvalid {
			t.Errorf("%s: refused %+v, want %s", name, report.Refused, CodeRefInvalid)
		}
	}
}
