// Parameters: one declared twice in one list is refused, as OpenAPI 3.1
// (sections 4.8.9 and 4.8.10) forbids it; an operation may still override a
// path-level parameter of the same name and location.

package openapi

import "testing"

func TestImportRefusesSameLevelDuplicateParameter(t *testing.T) {
	t.Parallel()
	spec := `{"openapi": "3.1.0", "info": {"title": "t", "version": "1"},
		"x-apiward-forward": {"strip_prefix": "/orders"},
		"paths": {
			"/orders/twice": {"get": {"operationId": "twice", "parameters": [
				{"name": "X-Probe", "in": "header", "required": true, "schema": {"type": "string"}},
				{"name": "X-Probe", "in": "header", "required": false, "schema": {"type": "string"}}]}},
			"/orders/override": {
				"parameters": [{"name": "X-Probe", "in": "header", "required": true, "schema": {"type": "string"}}],
				"get": {"operationId": "override", "parameters": [
					{"name": "X-Probe", "in": "header", "required": false, "schema": {"type": "string"}}]}}
		}}`
	report := imported(t, spec, testOptions())
	if code := refusedCode(report, "/orders/twice"); code != CodeKeyword {
		t.Errorf("same-level duplicate: refused %q, report %+v", code, report.Refused)
	}
	if code := refusedCode(report, "/orders/override"); code != "" || len(report.Mapped) != 1 {
		t.Errorf("operation override of a path parameter: refused %q, mapped %+v", code, report.Mapped)
	}
}
