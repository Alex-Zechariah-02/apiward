// What an export leaves out of the description, and that it reports each case.

package openapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// A root keyword of a header schema that no parameter can carry is reported,
// since the gateway still enforces it.
func TestExportReportsHeaderRootKeyword(t *testing.T) {
	t.Parallel()
	p := policyFixture(t, "policy-public.json")
	p.Operations = append(p.Operations, policy.Operation{ID: "site.pair", API: "site", Method: "GET", Target: "/pair", Access: "allow", Auth: "none",
		Headers: json.RawMessage(`{"type":"object","additionalProperties":true,"required":["X-Kept"],"properties":{"X-Kept":{"type":"string"}},"enum":["none"]}`)})
	doc, report, _ := exported(t, p, ExportOptions{API: "site"}, JSON)
	if at(t, doc, "paths", "/pair", "get", "parameters", 0, "name") != "X-Kept" {
		t.Error("the declared header is not exported")
	}
	var notes []string
	for _, changed := range report.Changed {
		if changed.Operation == "site.pair" && changed.Field == "headers" {
			notes = append(notes, changed.Note)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "enum") {
		t.Errorf("header notes %q, want one naming enum", notes)
	}
}

// A target is written only as a path the import maps back to it; any other
// is reported instead.
func TestExportOnlyImportableTargets(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ target, path string }{
		{"/", "/"},
		{"/a", "/a"},
		{"/a/*", "/a/{rest}"},
		{"/*", ""},
		{"/x/{id}", ""},
		{"/x{id}", ""},
	} {
		p := testBase()
		p.Permits = nil
		p.Operations = []policy.Operation{{ID: "orders.only", API: "orders", Method: "GET", Target: c.target, Access: "allow", Auth: "none"}}
		_, report, _ := exported(t, p, ExportOptions{API: "orders"}, JSON)
		omitted := slices.ContainsFunc(report.Changed, func(changed Changed) bool {
			return changed.Field == "target" && strings.HasPrefix(changed.Note, "Not exported")
		})
		if c.path == "" {
			if len(report.Exported) != 0 || !omitted {
				t.Errorf("%s: exported %+v, changed %+v; want it reported only", c.target, report.Exported, report.Changed)
			}
			continue
		}
		if omitted || len(report.Exported) != 1 || report.Exported[0].Path != c.path {
			t.Errorf("%s: exported %+v, changed %+v; want the path %s", c.target, report.Exported, report.Changed, c.path)
		}
	}
	report := imported(t, `{"openapi":"3.1.0","paths":{"/{x}":{"get":{"operationId":"x","security":[]}}}}`, testOptions())
	if refusedCode(report, "/{x}") != CodePathTemplate {
		t.Errorf("a path of one templated segment: refused %+v, want %s", report.Refused, CodePathTemplate)
	}
}
