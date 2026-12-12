// A request body, its content and a JSON media type entry that are not
// objects are refused as malformed members at their own pointer, not as a
// missing media type or schema.

package openapi

import "testing"

func TestBodyMembersMustBeObjects(t *testing.T) {
	t.Parallel()
	const path = "#/paths/~1x/post/requestBody"
	cases := []struct{ name, body, field string }{
		{"request body", `"x"`, path},
		{"content", `{"content":"x"}`, path + "/content"},
		{"media type", `{"content":{"application/json":"x"}}`, path + "/content/application~1json"},
	}
	for _, tc := range cases {
		spec := `{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/x":{"post":{"operationId":"x","requestBody":` + tc.body + `}}}}`
		_, report, err := Import([]byte(spec), JSON, testOptions())
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(report.Refused) != 1 || report.Refused[0].Code != CodeKeyword || report.Refused[0].Field != tc.field {
			t.Errorf("%s: refused %+v, want one %s at %s", tc.name, report.Refused, CodeKeyword, tc.field)
		}
	}
}
