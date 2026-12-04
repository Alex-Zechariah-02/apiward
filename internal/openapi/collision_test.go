// Import collisions: two operations on one method and target are refused
// only where the compiler would refuse them (TARGET_COLLISION).

package openapi

import "testing"

func TestImportWhenCollisions(t *testing.T) {
	for _, c := range [][2]string{
		{`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"}]}}},"/a/{y}":{"get":{"operationId":"b","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"2"}]}}}}}`, ""},
		{`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"}]}}},"/a/{y}":{"get":{"operationId":"b","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"}]}}}}}`, CodeTargetCollision},
		{`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a","security":[]}},"/a/{y}":{"get":{"operationId":"b","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"}]}}}}}`, ""},
		{`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"},{"name":"X-Tenant","value":"t"}]}}},"/a/{y}":{"get":{"operationId":"b","security":[],"x-apiward-when":{"headers":[{"name":"X-Version","value":"1"}]}}}}}`, ""},
	} {
		report := imported(t, c[0], testOptions())
		if refusedCode(report, "/a/{x}") != c[1] || refusedCode(report, "/a/{y}") != c[1] || (c[1] == "") != (len(report.Widened) == 2) {
			t.Fatalf("refused %+v, widened %+v", report.Refused, report.Widened)
		}
	}
}
