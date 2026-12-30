// Sign-in and parameters of one operation.

package openapi

import (
	"encoding/json"
	"net/http"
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
		c.entry.addNote(NoteSignIn)
		return nil
	case !isList:
		// A malformed requirement must never read as the empty list (public).
		return refuse(CodeSecurity, "", "The security requirement must be a list.")
	case len(list) == 0:
		c.op.Auth = policy.AuthNone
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
	node, refused := follow(m.root, raw, pointer, nil)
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
		name    string
		in      string
	}
	merged := []parameter{}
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
			node, refused := follow(m.root, raw, at, nil)
			if refused != nil {
				return refused
			}
			value, isObject := node.(map[string]any)
			if !isObject {
				return refuse(CodeKeyword, at, "A parameter must be an object.")
			}
			m.notice(value, "deprecated")
			m.unknown(value, parameterMembers)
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
				merged[position] = parameter{value, at, name, in}
				continue
			}
			index[in+" "+name] = len(merged)
			merged = append(merged, parameter{value, at, name, in})
		}
	}

	properties, required := map[string]any{}, []any{}
	for _, p := range merged {
		name := p.name
		in := p.in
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
	encoded, err := json.Marshal(headers)
	if err != nil {
		return refuse(CodeKeyword, "", "The header rule cannot be encoded as JSON.")
	}
	c.op.Headers = encoded
	return nil
}
