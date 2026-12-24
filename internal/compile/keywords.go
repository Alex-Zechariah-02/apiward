// JSON Schema keyword checks.

package compile

import (
	"encoding/json"
	"math/big"
	"slices"
	"strconv"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// SchemaKeywords lists the supported JSON Schema subset. A keyword missing
// here is refused, so the Dashboard, which states each one, learns of it.
func SchemaKeywords() []string {
	return []string{"type", "enum", "properties", "required", "additionalProperties",
		"minLength", "maxLength", "minimum", "maximum", "items", "minItems", "maxItems"}
}

// keywordTypes returns the types keyword applies to in the supported subset.
func keywordTypes(keyword string) ([]string, bool) {
	if !SchemaKeyword(keyword) {
		return nil, false
	}
	switch keyword {
	case "type", "enum":
		return []string{typeObject, typeArray, typeString, typeInteger, typeNumber, typeBoolean, typeNull}, true
	case "properties", "required", "additionalProperties":
		return []string{typeObject}, true
	case "minLength", "maxLength":
		return []string{typeString}, true
	case "minimum", "maximum":
		return []string{typeInteger, typeNumber}, true
	case "items", "minItems", "maxItems":
		return []string{typeArray}, true
	}
	return nil, false
}

// SchemaKeyword reports whether keyword belongs to the supported JSON Schema subset.
func SchemaKeyword(keyword string) bool {
	return slices.Contains(SchemaKeywords(), keyword)
}

func checkArrayKeywords(schema map[string]any, field string) error {
	value, present := schema["items"]
	if !present {
		return policy.Invalid(policy.CodeInvalidValue, "%s.items", field)
	}
	items, ok := value.(map[string]any)
	if !ok {
		return policy.Invalid(policy.CodeUnsupported, "%s.items", field)
	}
	if err := checkSchema(items, field+".items"); err != nil {
		return err
	}
	return checkSizes(schema, field, "minItems", "maxItems", policy.MaxJSONValues)
}

// checkTypes accepts a supported type name or a non-empty array of distinct
// ones.
func checkTypes(value any, field string) (map[string]bool, error) {
	var names []any
	switch v := value.(type) {
	case string:
		names = []any{v}
	case []any:
		names = v
	default:
		return nil, policy.Invalid(policy.CodeInvalidValue, "%s", field)
	}
	if len(names) == 0 {
		return nil, policy.Invalid(policy.CodeInvalidValue, "%s", field)
	}
	types := map[string]bool{}
	for _, item := range names {
		name, ok := item.(string)
		if !ok || types[name] {
			return nil, policy.Invalid(policy.CodeInvalidValue, "%s", field)
		}
		if !validSchemaType(name) {
			return nil, policy.Invalid(policy.CodeUnsupported, "%s", field)
		}
		types[name] = true
	}
	return types, nil
}

// properties returns the schema's properties member, nil when it is absent.
func properties(schema map[string]any, field string) (map[string]any, error) {
	value, present := schema["properties"]
	if !present {
		return nil, nil
	}
	properties, ok := value.(map[string]any)
	if !ok || len(properties) > policy.MaxSchemaProperties {
		return nil, policy.Invalid(policy.CodeInvalidValue, "%s.properties", field)
	}
	return properties, nil
}

func checkObjectKeywords(schema map[string]any, field string) error {
	if _, ok := schema["additionalProperties"].(bool); !ok {
		return policy.Invalid(policy.CodeInvalidValue, "%s.additionalProperties", field)
	}

	properties, err := properties(schema, field)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		child, ok := properties[name].(map[string]any)
		path := field + ".properties." + name
		if !ok {
			return policy.Invalid(policy.CodeUnsupported, "%s", path)
		}
		if err := checkSchema(child, path); err != nil {
			return err
		}
	}

	if value, present := schema["required"]; present {
		required, ok := value.([]any)
		if !ok {
			return policy.Invalid(policy.CodeInvalidValue, "%s.required", field)
		}
		seen := map[string]bool{}
		for _, item := range required {
			name, ok := item.(string)
			if !ok || seen[name] || properties[name] == nil {
				return policy.Invalid(policy.CodeInvalidValue, "%s.required", field)
			}
			seen[name] = true
		}
	}
	return nil
}

func checkEnum(schema map[string]any, field string) error {
	value, present := schema["enum"]
	if !present {
		return nil
	}
	values, ok := value.([]any)
	if !ok || len(values) == 0 || len(values) > policy.MaxEnumValues {
		return policy.Invalid(policy.CodeInvalidValue, "%s.enum", field)
	}
	for _, item := range values {
		switch item.(type) {
		case string, json.Number, bool, nil:
		default:
			return policy.Invalid(policy.CodeUnsupported, "%s.enum", field)
		}
	}
	return nil
}

func checkLengths(schema map[string]any, field string) error {
	return checkSizes(schema, field, "minLength", "maxLength", policy.MaxSchemaLength)
}

// checkSizes accepts the integer keywords least and most, each from 0 to
// limit, with least not above most.
func checkSizes(schema map[string]any, field, least, most string, limit int64) error {
	lower, upper := int64(0), limit
	for _, keyword := range []string{least, most} {
		value, present := schema[keyword]
		if !present {
			continue
		}
		number, ok := value.(json.Number)
		if !ok {
			return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, keyword)
		}
		n, err := strconv.ParseInt(string(number), 10, 64)
		if err != nil || n < 0 || n > limit {
			return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, keyword)
		}
		if keyword == least {
			lower = n
		} else {
			upper = n
		}
	}
	if lower > upper {
		return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, least)
	}
	return nil
}

func checkRange(schema map[string]any, field string) error {
	bounds := map[string]*big.Rat{}
	for _, keyword := range []string{"minimum", "maximum"} {
		value, present := schema[keyword]
		if !present {
			continue
		}
		// Numbers in a decoded schema are already bounded literals.
		number, ok := value.(json.Number)
		if !ok {
			return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, keyword)
		}
		rat, ok := new(big.Rat).SetString(string(number))
		if !ok {
			return policy.Invalid(policy.CodeInvalidValue, "%s.%s", field, keyword)
		}
		bounds[keyword] = rat
	}
	if bounds["minimum"] != nil && bounds["maximum"] != nil && bounds["minimum"].Cmp(bounds["maximum"]) > 0 {
		return policy.Invalid(policy.CodeInvalidValue, "%s.minimum", field)
	}
	return nil
}
