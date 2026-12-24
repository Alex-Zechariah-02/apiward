// YAML to JSON value conversion: refuses what JSON cannot express; YAML 1.2 core-schema scalars.

package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	yaml "go.yaml.in/yaml/v4"
)

// YAML 1.2.2 core schema (section 10.3.2), applied to plain scalars only.
var (
	coreNull    = regexp.MustCompile(`^(null|Null|NULL|~|)$`)
	coreTrue    = regexp.MustCompile(`^(true|True|TRUE)$`)
	coreFalse   = regexp.MustCompile(`^(false|False|FALSE)$`)
	coreDecimal = regexp.MustCompile(`^[-+]?[0-9]+$`)
	coreOctal   = regexp.MustCompile(`^0o[0-7]+$`)
	coreHex     = regexp.MustCompile(`^0x[0-9a-fA-F]+$`)
	coreFloat   = regexp.MustCompile(`^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$`)
	coreSpecial = regexp.MustCompile(`^([-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$`)
	jsonNumber  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?$`)
)

const quoted = yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

// readYAML converts exactly one YAML document into the value a JSON file
// with the same content would give. Errors name the line.
func readYAML(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("the description is not valid UTF-8")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, &yamlError{kind: yamlEmpty}
		}
		return nil, &yamlError{kind: yamlMalformed, cause: err}
	}
	var next yaml.Node
	err := decoder.Decode(&next)
	if err == nil {
		return nil, &yamlError{kind: yamlDocuments, line: firstLine(&next)}
	}
	if !errors.Is(err, io.EOF) {
		return nil, &yamlError{kind: yamlMalformed, cause: err}
	}
	if len(document.Content) != 1 {
		return nil, &yamlError{kind: yamlEmpty}
	}
	return convert(document.Content[0], 1)
}

func firstLine(node *yaml.Node) int {
	if len(node.Content) > 0 {
		return node.Content[0].Line
	}
	return node.Line
}

// convert maps one node; depth counts the containers enclosing and including it.
func convert(node *yaml.Node, depth int) (any, error) {
	switch {
	case node.Anchor != "" || node.Kind == yaml.AliasNode:
		return nil, &yamlError{kind: yamlAnchors, line: node.Line}
	case node.Style&yaml.TaggedStyle != 0:
		return nil, &yamlError{kind: yamlTags, line: node.Line}
	case node.Kind != yaml.ScalarNode && depth > policy.MaxJSONDepth:
		return nil, &yamlError{kind: yamlDepth, line: node.Line, limit: policy.MaxJSONDepth}
	}
	switch node.Kind {
	case yaml.ScalarNode:
		return scalar(node)
	case yaml.SequenceNode:
		return sequence(node, depth)
	case yaml.MappingNode:
		return mapping(node, depth)
	case yaml.DocumentNode, yaml.AliasNode, yaml.StreamNode:
	}
	return nil, fmt.Errorf("line %d: unsupported YAML node", node.Line)
}

func sequence(node *yaml.Node, depth int) (any, error) {
	items := make([]any, 0, len(node.Content))
	for _, child := range node.Content {
		item, err := convert(child, depth+1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func mapping(node *yaml.Node, depth int) (any, error) {
	members := make(map[string]any, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		name, err := key(node.Content[i])
		if err != nil {
			return nil, err
		}
		if _, repeated := members[name]; repeated {
			return nil, &yamlError{kind: yamlDuplicate, line: node.Content[i].Line, value: name}
		}
		if members[name], err = convert(node.Content[i+1], depth+1); err != nil {
			return nil, err
		}
	}
	return members, nil
}

// key accepts only a scalar that is a string under the core schema.
func key(node *yaml.Node) (string, error) {
	if node.Kind != yaml.ScalarNode {
		return "", &yamlError{kind: yamlKeyType, line: node.Line}
	}
	if node.Tag == "!!merge" {
		return "", &yamlError{kind: yamlMergeKey, line: node.Line}
	}
	value, err := convert(node, 0)
	if err != nil {
		return "", err
	}
	name, ok := value.(string)
	if !ok {
		return "", &yamlError{kind: yamlKeyType, line: node.Line}
	}
	return name, nil
}

// scalar resolves a scalar: quoted and block scalars are strings; plain ones
// follow the core schema, not the library's resolver (which reads 0777 as
// octal and 1_000 as an integer).
func scalar(node *yaml.Node) (any, error) {
	text := node.Value
	if node.Style&quoted != 0 {
		return text, nil
	}
	switch {
	case coreNull.MatchString(text):
		return nil, nil
	case coreTrue.MatchString(text):
		return true, nil
	case coreFalse.MatchString(text):
		return false, nil
	case coreSpecial.MatchString(text):
		return nil, &yamlError{kind: yamlNonJSON, line: node.Line, value: text}
	case jsonNumber.MatchString(text):
		return bounded(json.Number(text), node.Line)
	case coreDecimal.MatchString(text):
		return integer(strings.TrimPrefix(text, "+"), 10, node.Line)
	case coreOctal.MatchString(text):
		return integer(text[2:], 8, node.Line)
	case coreHex.MatchString(text):
		return integer(text[2:], 16, node.Line)
	case coreFloat.MatchString(text):
		number, err := bounded(float(text), node.Line)
		if err != nil {
			return nil, err
		}
		if _, err := strconv.ParseFloat(string(number), 64); err != nil {
			return nil, fmt.Errorf("line %d: number out of range", node.Line)
		}
		return number, nil
	}
	return text, nil
}

// float writes a core-schema float as a JSON number, keeping its fraction digits.
func float(text string) json.Number {
	text = strings.TrimPrefix(text, "+")
	mantissa, exponent := text, ""
	if at := strings.IndexAny(mantissa, "eE"); at >= 0 {
		mantissa, exponent = mantissa[:at], mantissa[at:]
	}
	sign := ""
	if strings.HasPrefix(mantissa, "-") {
		sign, mantissa = "-", mantissa[1:]
	}
	whole, fraction, dot := strings.Cut(mantissa, ".")
	whole = strings.TrimLeft(whole, "0")
	if whole == "" {
		whole = "0"
	}
	if dot && fraction == "" {
		fraction = "0"
	}
	if dot {
		whole += "." + fraction
	}
	return json.Number(sign + whole + exponent)
}

func bounded(number json.Number, line int) (json.Number, error) {
	if len(number) > policy.MaxNumberLength {
		return "", longNumber(line)
	}
	return number, nil
}

func longNumber(line int) error {
	return &yamlError{kind: yamlNumberLength, line: line, limit: policy.MaxNumberLength}
}

func integer(text string, base, line int) (json.Number, error) {
	digits, negative := strings.CutPrefix(text, "-")
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0", nil
	}
	// Even in base eight, two significant digits per decimal digit suffice to bound the conversion.
	if len(digits) > 2*policy.MaxNumberLength {
		return "", longNumber(line)
	}
	if negative {
		digits = "-" + digits
	}
	number, ok := new(big.Int).SetString(digits, base)
	if !ok {
		return "", fmt.Errorf("line %d: invalid integer %q", line, policy.Clip(digits))
	}
	return bounded(json.Number(number.String()), line)
}

// encode writes a description as 2-space JSON, or as block YAML
// made from that JSON text, so both formats hold the same values and the
// import reads either back alike.
func encode(document map[string]any, format Format) ([]byte, error) {
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	if format == JSON {
		return append(data, '\n'), nil
	}
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return nil, err
	}
	plain(&node)
	var out bytes.Buffer
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&node); err != nil {
		return nil, err
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// plain drops the JSON flow and quoting styles; the encoder still quotes
// every string that would otherwise read as another type.
func plain(node *yaml.Node) {
	node.Style = 0
	for _, child := range node.Content {
		plain(child)
	}
}
