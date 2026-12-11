// Sign-in, parameters and request body of one operation.

package openapi

import (
	"encoding/json"
	"mime"
	"net/http"
	"reflect"
	"strconv"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// emptyBodyNote states the gateway's behaviour (internal/pipeline/validation.go
// readBody) for a request without a body to an operation with a body rule.
const emptyBodyNote = "The description allows no body; the gateway refuses a request without one (415 without a JSON Content-Type, else 415 content_encoding unless Content-Encoding is absent or identity, else 400 malformed_json)."

// security sets the operation's sign-in from the effective requirement.
func (m *mapper) security(object map[string]any, c *candidate) *refusal {
	requirements, stated := object["security"]
	if !stated {
		requirements, stated = m.root["security"]
	}
	list, isList := requirements.([]any)
	switch {
	case !stated:
		c.op.Auth = policy.AuthRequired
		c.entry.addNote(NoteDefaultSignIn)
		return nil
	case !isList:
		// A malformed requirement must never read as the empty list (public).
		return refuse(CodeSecurity, "", "The security requirement must be a list.")
	case len(list) == 0:
		c.op.Auth = "none"
		c.entry.addNote("public: consider a rate limit by client address")
		return nil
	}
	components, isObject := m.root["components"].(map[string]any)
	if _, present := m.root["components"]; present && !isObject {
		return refuse(CodeSecurity, "", "The components member is not an object.")
	}
	defined, isObject := components["securitySchemes"].(map[string]any)
	if _, present := components["securitySchemes"]; present && !isObject {
		return refuse(CodeSecurity, "", "The securitySchemes member is not an object.")
	}
	for _, item := range list {
		requirement, isObject := item.(map[string]any)
		if !isObject {
			return refuse(CodeSecurity, "", "A security requirement must be an object.")
		}
		if len(requirement) == 0 {
			return refuse(CodeSecurity, "", "Optional sign-in ({}) cannot be expressed; make it required or public.")
		}
		if len(requirement) > 1 {
			return refuse(CodeSecurity, "", "A requirement naming several schemes needs all of them; the gateway checks one bearer token.")
		}
		for _, name := range sortedKeys(requirement) {
			if refused := m.scheme(defined, name); refused != nil {
				return refused
			}
			scopes, isList := requirement[name].([]any)
			if !isList {
				return refuse(CodeSecurity, "", "The security requirement for %q must be a list of scope names.", policy.Clip(name))
			}
			for _, scope := range scopes {
				text, isString := scope.(string)
				if !isString {
					return refuse(CodeSecurity, "", "The security requirement for %q must be a list of scope names.", policy.Clip(name))
				}
				c.scopes = append(c.scopes, policy.Clip(text))
			}
		}
	}
	c.op.Auth = policy.AuthRequired
	return nil
}

// scheme accepts only schemes that present a bearer token.
func (m *mapper) scheme(defined map[string]any, name string) *refusal {
	pointer := "#/components/securitySchemes/" + escape(name)
	raw, present := defined[name]
	if !present {
		return refuse(CodeSecurity, "", "The security scheme %q is not defined.", policy.Clip(name))
	}
	node, refused := follow(m.root, raw, pointer)
	if refused != nil {
		return refused
	}
	scheme, isObject := node.(map[string]any)
	if !isObject {
		return refuse(CodeSecurity, "", "The security scheme %q is not an object.", policy.Clip(name))
	}
	kind, kindOK := scheme["type"].(string)
	if !kindOK {
		return refuse(CodeSecurity, "", "The security scheme %q needs a string type.", policy.Clip(name))
	}
	var httpScheme string
	if kind == "http" {
		var schemeOK bool
		httpScheme, schemeOK = scheme["scheme"].(string)
		if !schemeOK {
			return refuse(CodeSecurity, "", "The security scheme %q needs a string scheme.", policy.Clip(name))
		}
	}
	bearer := kind == "http" && strings.EqualFold(httpScheme, "bearer")
	if bearer || kind == "oauth2" || kind == "openIdConnect" {
		return nil
	}
	return refuse(CodeSecurity, "", "Sign-in by %q cannot be enforced; only bearer tokens are checked.", policy.Clip(kind+" "+httpScheme))
}

// parameters maps header parameters to the header schema and lists the rest.
// Operation parameters replace path-level ones with the same name and location.
func (m *mapper) parameters(item, object map[string]any, itemPointer, pointer string, c *candidate, s *schemas) *refusal {
	type parameter struct {
		value   map[string]any
		pointer string
	}
	var merged []parameter
	index := map[string]int{}
	for _, level := range []struct {
		list    any
		pointer string
	}{{item["parameters"], itemPointer + "/parameters"}, {object["parameters"], pointer + "/parameters"}} {
		list, isList := level.list.([]any)
		// Any other value would read as no parameters, dropping their checks silently.
		if level.list != nil && !isList {
			return refuse(CodeKeyword, level.pointer, "parameters must be a list.")
		}
		declared := map[string]bool{}
		for i, raw := range list {
			at := located(raw, level.pointer+"/"+strconv.Itoa(i))
			node, refused := follow(m.root, raw, at)
			if refused != nil {
				return refused
			}
			value, isObject := node.(map[string]any)
			if !isObject {
				return refuse(CodeKeyword, at, "A parameter must be an object.")
			}
			name, nameOK := value["name"].(string)
			in, inOK := value["in"].(string)
			// A mistyped member would otherwise change what is enforced
			// silently (a non-boolean required makes the header optional).
			_, requiredOK := value["required"].(bool)
			if _, present := value["required"]; !nameOK || !inOK || present && !requiredOK {
				return refuse(CodeKeyword, at, "A parameter needs a string name and in, and required must be true or false.")
			}
			// OpenAPI 3.1 allows one per name and location in a list; only an operation overrides its path.
			if declared[in+" "+name] {
				return refuse(CodeKeyword, at, "Parameter %q in %s is declared twice in one list.", policy.Clip(name), policy.Clip(in))
			}
			declared[in+" "+name] = true
			if position, seen := index[in+" "+name]; seen {
				merged[position] = parameter{value, at}
				continue
			}
			index[in+" "+name] = len(merged)
			merged = append(merged, parameter{value, at})
		}
	}

	properties, required := map[string]any{}, []any{}
	for _, p := range merged {
		name, _ := p.value["name"].(string)
		in, _ := p.value["in"].(string)
		canonical := http.CanonicalHeaderKey(name)
		// OpenAPI ignores header parameters named Accept, Content-Type and Authorization.
		ignored := canonical == "Accept" || canonical == "Content-Type" || canonical == "Authorization"
		// The gateway validates headers and bodies only, so the other locations are listed.
		if in != "header" || ignored {
			c.notEnforced = append(c.notEnforced, NotEnforced{Operation: c.op.ID, Parameter: policy.Clip(name), In: policy.Clip(in)})
			continue
		}
		if _, present := p.value["content"]; present {
			return refuse(CodeKeyword, p.pointer+"/content", "Header parameters described by content cannot be validated.")
		}
		schema, present := p.value["schema"]
		if !present {
			schema = map[string]any{}
		}
		// The gateway reads one value per canonical name, so two spellings
		// would be one header with two schemas.
		if _, taken := properties[canonical]; taken {
			return refuse(CodeKeyword, p.pointer, "Two header parameters name the header %s.", policy.Clip(canonical))
		}
		converted, refused := s.convert(schema, p.pointer+"/schema", "headers.properties."+canonical, 1, nil)
		if refused != nil {
			return refused
		}
		// The gateway compares a header value as text; the compiler would
		// refuse any other type with its own field path, not the parameter.
		if object, isObject := converted.(map[string]any); !isObject || object["type"] != "string" {
			return refuse(CodeKeyword, p.pointer+"/schema", "The header parameter %s needs a schema of type string: the gateway validates header values as text.", policy.Clip(name))
		}
		properties[canonical] = converted
		if isRequired, isBool := p.value["required"].(bool); isBool && isRequired {
			required = append(required, canonical)
		}
	}
	if len(properties) == 0 {
		return nil
	}
	// The compiler requires this keyword; the gateway checks only the headers the rule names.
	headers := map[string]any{"type": "object", "properties": properties, "additionalProperties": true}
	if len(required) > 0 {
		headers["required"] = required
	}
	c.op.Headers, _ = json.Marshal(headers)
	return nil
}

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
	requestBody, _ := node.(map[string]any)
	_, requiredOK := requestBody["required"].(bool)
	if _, present := requestBody["required"]; present && !requiredOK {
		return refuse(CodeKeyword, at+"/required", "The request body's required member must be true or false.")
	}
	content, _ := requestBody["content"].(map[string]any)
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
	first, _ := content[types[0]].(map[string]any)
	for _, name := range types {
		this, _ := content[name].(map[string]any)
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
	c.op.Body = &policy.BodyRule{MaxBytes: c.maxBytes}
	c.op.Body.Schema, _ = json.Marshal(converted)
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
