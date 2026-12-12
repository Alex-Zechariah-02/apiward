// The request body of one operation and where an object is defined.

package openapi

import (
	"encoding/json"
	"mime"
	"reflect"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// body maps a JSON request body to a body rule.
func (m *mapper) body(object map[string]any, pointer string, c *candidate, s *schemas) *refusal {
	raw, present := object["requestBody"]
	if !present {
		if c.maxBytes > 0 {
			return refuse(CodeExtension, maxBytesExtension, maxBytesExtension+" needs a request body.")
		}
		return nil
	}
	at := located(raw, pointer+"/requestBody")
	node, refused := follow(m.root, raw, at)
	if refused != nil {
		return refused
	}
	requestBody, isObject := node.(map[string]any)
	if !isObject {
		return refuse(CodeKeyword, at, "The request body must be an object.")
	}
	_, requiredOK := requestBody["required"].(bool)
	if _, present := requestBody["required"]; present && !requiredOK {
		return refuse(CodeKeyword, at+"/required", "The request body's required member must be true or false.")
	}
	content, isObject := requestBody["content"].(map[string]any)
	if _, present := requestBody["content"]; present && !isObject {
		return refuse(CodeKeyword, at+"/content", "The request body content must be an object.")
	}
	if len(content) == 0 {
		return refuse(CodeMediaType, "", "The request body names no media type.")
	}
	// The JSON media types share one body rule; any other type is reported,
	// since the gateway refuses a body it cannot validate with 415.
	var types, others []string
	for _, name := range sortedKeys(content) {
		mediaType, params, err := mime.ParseMediaType(name)
		if err == nil && (mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")) {
			types = append(types, name)
		}
		// The data plane accepts only application/json with at most a UTF-8 charset.
		jsonParams := len(params) == 0 || len(params) == 1 && strings.EqualFold(params["charset"], "utf-8")
		if err != nil || mediaType != "application/json" || !jsonParams {
			others = append(others, policy.Clip(name))
		}
	}
	if len(types) == 0 {
		return refuse(CodeMediaType, "", "Only JSON request bodies can be validated; found %q.", policy.Clip(sortedKeys(content)[0]))
	}
	first, isObject := content[types[0]].(map[string]any)
	if !isObject {
		return refuse(CodeKeyword, at+"/content/"+escape(types[0]), "A media type must be an object.")
	}
	for _, name := range types {
		this, isObject := content[name].(map[string]any)
		if !isObject {
			return refuse(CodeKeyword, at+"/content/"+escape(name), "A media type must be an object.")
		}
		if !reflect.DeepEqual(first["schema"], this["schema"]) {
			return refuse(CodeMediaType, "", "The JSON media types have different schemas; one body rule cannot express both.")
		}
	}

	if c.maxBytes == 0 {
		c.maxBytes = m.options.MaxBodyBytes
		c.assumed = append(c.assumed, Assumed{Operation: c.op.ID, Field: "body.max_bytes", Value: c.maxBytes})
	}
	// A null schema ("schema:" with no value in YAML) is no schema either.
	schema := first["schema"]
	if schema == nil {
		return refuse(CodeSchemaMissing, at+"/content/"+escape(types[0]), "The JSON request body has no schema; the gateway validates every JSON body against one.")
	}
	converted, refused := s.convert(schema, at+"/content/"+escape(types[0])+"/schema", "body.schema", 1, nil)
	if refused != nil {
		return refused
	}
	encoded, err := json.Marshal(converted)
	if err != nil {
		return refuse(CodeKeyword, at+"/content/"+escape(types[0])+"/schema", "The body schema cannot be encoded as JSON.")
	}
	c.op.Body = &policy.BodyRule{MaxBytes: c.maxBytes, Schema: encoded}
	if isRequired, isBool := requestBody["required"].(bool); !isBool || !isRequired {
		c.changed = append(c.changed, Changed{Operation: c.op.ID, Field: "body", Note: emptyBodyNote})
	}
	if len(others) > 0 {
		c.changed = append(c.changed, Changed{Operation: c.op.ID, Field: "body.media_type",
			Note: "The gateway accepts only Content-Type application/json; a request sent as " + strings.Join(others, " or ") + " is refused with 415."})
	}
	return nil
}

// located is where an object is defined: its reference target, or pointer.
func located(raw any, pointer string) string {
	if object, ok := raw.(map[string]any); ok {
		if ref, ok := object["$ref"].(string); ok {
			return ref
		}
	}
	return pointer
}
