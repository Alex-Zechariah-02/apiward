// Bounded JSON Schema compilation for bodies and headers.

package compile

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// schemaURL names each schema inside its own compiler. Schemas never refer to
// other resources, and the compiler has no loader, so nothing is ever fetched.
const schemaURL = "urn:gateway:schema"

// BodyRule is a compiled body declaration.
type BodyRule struct {
	maxBytes int64
	schema   *jsonschema.Schema
}

// headerRule is a compiled header schema and the header names it declares.
type headerRule struct {
	names  []string
	schema *jsonschema.Schema
}

type schemaKind int

const (
	SchemaBody schemaKind = iota
	SchemaHeaders
)

const (
	typeObject  string = "object"
	typeArray   string = "array"
	typeString  string = "string"
	typeInteger string = "integer"
	typeNumber  string = "number"
	typeBoolean string = "boolean"
	typeNull    string = "null"
)

func validSchemaType(name string) bool {
	switch name {
	case typeObject, typeArray, typeString, typeInteger, typeNumber, typeBoolean, typeNull:
		return true
	}
	return false
}

// CompileSchema accepts a JSON Schema 2020-12 document only if every keyword
// in it belongs to the supported subset, then compiles it with the library.
// Checking the subset first means no keyword is ever silently ignored. It
// also returns the decoded root object.
func CompileSchema(raw json.RawMessage, kind schemaKind, field string) (*jsonschema.Schema, map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil, policy.Invalid(policy.CodeInvalidValue, "%s", field)
	}
	// A schema has its own depth budget (policy.MaxSchemaDepth), as the
	// policy's member scan gives it.
	document, reason := policy.DecodeBounded(raw, policy.MaxSchemaDepth, policy.MaxJSONValues)
	if reason != "" {
		return nil, nil, policy.Invalid(policy.CodeSchemaInvalid, "%s", field)
	}
	root, ok := document.(map[string]any)
	if !ok || (root["type"] != "object" && (kind == SchemaHeaders || root["type"] != "array")) {
		return nil, nil, policy.Invalid(policy.CodeInvalidValue, "%s.type", field)
	}
	if err := checkSchema(root, field); err != nil {
		return nil, nil, err
	}
	if kind == SchemaHeaders {
		if err := checkHeaderSchema(root, field); err != nil {
			return nil, nil, err
		}
	}

	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	if err := compiler.AddResource(schemaURL, document); err != nil {
		return nil, nil, policy.Invalid(policy.CodeSchemaInvalid, "%s", field)
	}
	schema, err := compiler.Compile(schemaURL)
	if err != nil {
		return nil, nil, policy.Invalid(policy.CodeSchemaInvalid, "%s", field)
	}
	return schema, root, nil
}

// schemaSet compiles each distinct schema of one policy once and shares the
// result, which is read-only: OpenAPI imports repeat a shared component in
// every operation that uses it, and compiling a schema costs about 37 KB and
// 0.15 ms, most of it the library's metaschema check.
type schemaSet map[schemaKey]compiledSchema

// schemaKey is a schema's kind and compact JSON text.
type schemaKey struct {
	kind schemaKind
	text string
}

type compiledSchema struct {
	schema *jsonschema.Schema
	root   map[string]any
}

// compile returns raw compiled as CompileSchema would, reusing an earlier
// result for the same kind and the same compact JSON text.
func (set schemaSet) compile(raw json.RawMessage, kind schemaKind, field string) (*jsonschema.Schema, map[string]any, error) {
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil {
		return CompileSchema(raw, kind, field)
	}
	key := schemaKey{kind: kind, text: compact.String()}
	if c, ok := set[key]; ok {
		return c.schema, c.root, nil
	}
	schema, root, err := CompileSchema(raw, kind, field)
	if err == nil {
		set[key] = compiledSchema{schema: schema, root: root}
	}
	return schema, root, err
}

func compileHeaders(schemas schemaSet, raw json.RawMessage, field string) (*headerRule, error) {
	schema, root, err := schemas.compile(raw, SchemaHeaders, field)
	if err != nil {
		return nil, err
	}
	properties, _ := root["properties"].(map[string]any)
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	slices.Sort(names)
	return &headerRule{names: names, schema: schema}, nil
}

// checkSchema checks one schema node and its property schemas against the
// supported subset: every node is an object with a type; object keywords need
// type object, which must state additionalProperties; string keywords need
// type string; numeric keywords need type integer or number.
func checkSchema(schema map[string]any, field string) error {
	types, err := checkTypes(schema["type"], field+".type")
	if err != nil {
		return err
	}
	keywords := make([]string, 0, len(schema))
	for keyword := range schema {
		keywords = append(keywords, keyword)
	}
	slices.Sort(keywords)
	for _, keyword := range keywords {
		appliesTo, supported := keywordTypes(keyword)
		if !supported {
			return policy.Invalid(policy.CodeUnsupported, "%s.%s", field, keyword)
		}
		applies := slices.ContainsFunc(appliesTo, func(name string) bool { return types[name] })
		if !applies {
			return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, keyword)
		}
	}

	if types["object"] {
		if err := checkObjectKeywords(schema, field); err != nil {
			return err
		}
	}
	if types["array"] {
		if err := checkArrayKeywords(schema, field); err != nil {
			return err
		}
	}
	if err := checkEnum(schema, field); err != nil {
		return err
	}
	if err := checkLengths(schema, field); err != nil {
		return err
	}
	return checkRange(schema, field)
}

// unforwardedHeader reports whether name is a request field that an upstream
// would not receive as the gateway validated it: the credential, which the
// gateway consumes; the hop-by-hop fields, which the proxy removes (RFC 9110,
// section 7.6.1); Host and Content-Length, which net/http keeps outside the
// header map or writes from the body actually sent; the forwarding fields,
// which the proxy removes, replaces or extends; and Expect, which the proxy
// removes once the gateway has read the whole body.
func unforwardedHeader(name string) bool {
	switch name {
	case "Authorization",
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
		"Host", "Content-Length",
		"Forwarded", ForwardedForHeader, "X-Forwarded-Host", "X-Forwarded-Proto", "Via",
		"Expect":
		return true
	}
	return false
}

// checkHeaderSchema requires every declared header to be a canonical header
// name, with a string schema, that reaches the upstream as validated: neither
// a header the gateway sets nor an unforwarded one.
func checkHeaderSchema(root map[string]any, field string) error {
	properties, _ := root["properties"].(map[string]any)
	for name, value := range properties {
		path := field + ".properties." + name
		if !policyHeader(name) {
			return policy.Invalid(policy.CodeInvalidValue, "%s", path)
		}
		if property, ok := value.(map[string]any); !ok || property["type"] != "string" {
			return policy.Invalid(policy.CodeInvalidValue, "%s.type", path)
		}
	}
	return nil
}

// isHeaderName accepts canonical header names of letters, digits and '-'.
func isHeaderName(name string) bool {
	if name == "" || len(name) > policy.MaxHeaderName || http.CanonicalHeaderKey(name) != name {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		alphanumeric := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !alphanumeric && c != '-' {
			return false
		}
	}
	return true
}

// policyHeader reports whether name is a canonical header reaching the upstream as validated, the only kind a policy may name.
func policyHeader(name string) bool {
	return isHeaderName(name) && !IsGatewayHeader(name) && !unforwardedHeader(name)
}
