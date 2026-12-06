// Policy encoding: canonical member order, schema bounds, module members and
// required lists that are not all names.

package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCanonicalOrder(t *testing.T) {
	shuffled := Policy{
		SchemaVersion: SchemaVersion, Profile: ProfileCore,
		Upstreams: []Upstream{{ID: "b", Dial: "127.0.0.1:2"}, {ID: "a", Dial: "127.0.0.1:1"}},
		APIs:      []API{{ID: "y", Upstream: "b"}, {ID: "x", Upstream: "a"}},
		Operations: []Operation{
			{ID: "y.patch", API: "y", Method: "PATCH", Target: "/y"},
			{ID: "y.get", API: "y", Method: "GET", Target: "/y", When: &When{Hosts: []string{"b.test", "a.test"},
				Headers: []HeaderCondition{{Name: "x-z", Value: "1"}, {Name: "X-A", Value: "2"}}}},
			{ID: "x.post", API: "x", Method: "POST", Target: "/x/*",
				Body: &BodyRule{MaxBytes: 10, Schema: json.RawMessage(`{"type":"object","required":["b","a"],"additionalProperties":false,"properties":{"b":{"type":"string"},"a":{"type":"integer","maximum":1e3}}}`)}},
			{ID: "y.delete", API: "y", Method: "DELETE", Target: "/y"},
			{ID: "x.get", API: "x", Method: "GET", Target: "/x"},
		},
		Roles:   []Role{{ID: "B"}, {ID: "A"}},
		Permits: []Permit{{Role: "B", Operation: "y.get"}, {Role: "A", Operation: "y.get"}, {Role: "A", Operation: "x.get"}},
	}
	original, err := json.Marshal(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Encode(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(shuffled)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatal("Encode changed its input")
	}
	var decoded Policy
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, op := range decoded.Operations {
		order = append(order, op.ID)
	}
	if want := "x.get x.post y.get y.delete y.patch"; strings.Join(order, " ") != want {
		t.Fatalf("operations %v, want %s", order, want)
	}
	if decoded.Upstreams[0].ID != "a" || decoded.APIs[0].ID != "x" || decoded.Roles[0].ID != "A" {
		t.Fatalf("upstreams, APIs or roles not sorted: %s", got)
	}
	permits := decoded.Permits
	if permits[0] != (Permit{"A", "x.get"}) || permits[1] != (Permit{"A", "y.get"}) || permits[2] != (Permit{"B", "y.get"}) {
		t.Fatalf("permits %v", permits)
	}
	when, err := json.Marshal(decoded.Operations[2].When)
	if err != nil {
		t.Fatal(err)
	}
	if string(when) != `{"hosts":["a.test","b.test"],"headers":[{"name":"X-A","value":"2"},{"name":"X-Z","value":"1"}]}` {
		t.Fatalf("conditions %s", when)
	}
	wantSchema := `{"additionalProperties":false,"properties":{"a":{"maximum":1e3,"type":"integer"},"b":{"type":"string"}},"required":["a","b"],"type":"object"}`
	if compact := compactJSON(t, decoded.Operations[1].Body.Schema); compact != wantSchema {
		t.Fatalf("schema %s, want %s", compact, wantSchema)
	}
	if !strings.HasSuffix(string(got), "}\n") || !strings.Contains(string(got), "\n  \"profile\": \"core\",\n") {
		t.Fatalf("not 2-space JSON with a trailing newline:\n%s", got)
	}
	again, err := Encode(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(got) {
		t.Fatal("Encode is not stable on its own output")
	}
}

func TestCanonicalEmptyLists(t *testing.T) {
	got, err := Encode(Policy{SchemaVersion: SchemaVersion, Profile: ProfileCore})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "null") {
		t.Fatalf("empty lists encoded as null:\n%s", got)
	}
}

func TestCanonicalKeepsEnumData(t *testing.T) {
	schema := `{"type":"array","items":{"type":"object","required":["z","y"],"additionalProperties":true,"enum":[{"required":["b","a"]}]}}`
	got, err := Encode(Policy{Operations: []Operation{{ID: "a", Body: &BodyRule{MaxBytes: 1, Schema: json.RawMessage(schema)}}}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded Policy
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	want := `{"items":{"additionalProperties":true,"enum":[{"required":["b","a"]}],"required":["y","z"],"type":"object"},"type":"array"}`
	if compact := compactJSON(t, decoded.Operations[0].Body.Schema); compact != want {
		t.Fatalf("schema %s, want %s", compact, want)
	}
}

func TestCanonicalRejectsBadSchema(t *testing.T) {
	bad := Policy{Operations: []Operation{{ID: "a", Headers: json.RawMessage(`{"a":1,"a":2}`)}}}
	if _, err := Encode(bad); err == nil {
		t.Fatal("a schema with a repeated member was encoded")
	}
}

func TestCanonicalRejectsNonObjectProperties(t *testing.T) {
	bad := Policy{Operations: []Operation{{ID: "a", Headers: json.RawMessage(`{"type":"object","properties":1}`)}}}
	if _, err := Encode(bad); err == nil {
		t.Fatal("a schema whose properties member is not an object was encoded")
	}
}

func compactJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	value, reason := DecodeJSON(raw)
	if reason != "" {
		t.Fatal(reason)
	}
	out, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A schema is re-encoded under the JSON value bound every schema meets, not
// the string length bound.
func TestEncodeSchemaBound(t *testing.T) {
	schema := func(items int) json.RawMessage {
		return json.RawMessage("[" + strings.TrimSuffix(strings.Repeat("1,", items), ",") + "]")
	}
	encode := func(items int) error {
		_, err := Encode(Policy{SchemaVersion: SchemaVersion, Profile: ProfileCore, Operations: []Operation{{ID: "x", Headers: schema(items)}}})
		return err
	}
	if err := encode(MaxJSONValues - 1); err != nil {
		t.Fatalf("schema at the value bound: %v", err)
	}
	if err := encode(MaxJSONValues); err == nil {
		t.Fatal("schema past the value bound encoded")
	}
}

// An operation's module members follow its own members in ID order, each
// value with sorted members; an invalid value of its own is an error, not a
// panic, even with module members.
func TestEncodeModuleMembers(t *testing.T) {
	op := Operation{ID: "x", API: "a", Method: "GET", Target: "/a/x",
		Modules: map[string]json.RawMessage{"m_b": json.RawMessage(`{"z":1,"a":2}`), "m_a": json.RawMessage(`"on"`)}}
	data, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(data), `,"m_a":"on","m_b":{"a":2,"z":1}}`) {
		t.Fatalf("encoded %s, want the module members last in ID order", data)
	}
	op.Headers = json.RawMessage(`{`)
	if _, err := json.Marshal(op); err == nil {
		t.Fatal("an invalid header schema was encoded")
	}
}

// A schema's required list is sorted only when every entry is a name; one
// with another value is kept as written.
func TestEncodeKeepsMixedRequired(t *testing.T) {
	p := Policy{SchemaVersion: SchemaVersion, Profile: ProfileCore, Operations: []Operation{{ID: "x", API: "a", Method: "POST", Target: "/a/x",
		Body: &BodyRule{MaxBytes: 10, Schema: json.RawMessage(`{"type":"object","required":["b",1,"a"]}`)}}}}
	data, err := Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	if compact := strings.Join(strings.Fields(string(data)), ""); !strings.Contains(compact, `"required":["b",1,"a"]`) {
		t.Fatalf("encoded %s, want the mixed required list as written", data)
	}
}

// A schema deeper than MaxJSONDepth but within MaxSchemaDepth encodes cleanly,
// matching checkMembers and CompileSchema.
func TestEncodeAllowsMaxSchemaDepth(t *testing.T) {
	depth := MaxJSONDepth + 4
	raw := strings.Repeat(`{"a":`, depth-1) + `{"type":"string"}` + strings.Repeat(`}`, depth-1)
	p := Policy{SchemaVersion: SchemaVersion, Profile: ProfileCore, Operations: []Operation{{ID: "x", API: "a", Method: "POST", Target: "/a/x",
		Body: &BodyRule{MaxBytes: 10, Schema: json.RawMessage(raw)}}}}
	if _, err := Encode(p); err != nil {
		t.Fatalf("Encode rejected valid depth-%d schema (MaxSchemaDepth=%d): %v", depth, MaxSchemaDepth, err)
	}
}
