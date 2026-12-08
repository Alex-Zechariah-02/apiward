// YAML refusal errors: each refusal carries a typed kind and keeps the operator's message.

package openapi

import (
	"fmt"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

type yamlKind int

const (
	yamlEmpty yamlKind = iota
	yamlMalformed
	yamlDocuments
	yamlAnchors
	yamlTags
	yamlDepth
	yamlDuplicate
	yamlKeyType
	yamlMergeKey
	yamlNonJSON
	yamlNumberLength
)

type yamlError struct {
	kind  yamlKind
	line  int
	limit int
	value string
	cause error
}

func (e *yamlError) Error() string {
	switch e.kind {
	case yamlEmpty:
		return "the description is empty"
	case yamlMalformed:
		return fmt.Sprintf("not valid YAML: %s", policy.Clip(e.cause.Error()))
	case yamlDocuments:
		return fmt.Sprintf("line %d: more than one document", e.line)
	case yamlAnchors:
		return fmt.Sprintf("line %d: anchors and aliases are not supported", e.line)
	case yamlTags:
		return fmt.Sprintf("line %d: tags are not supported", e.line)
	case yamlDepth:
		return fmt.Sprintf("line %d: nested deeper than %d", e.line, e.limit)
	case yamlDuplicate:
		return fmt.Sprintf("line %d: duplicate key %q", e.line, policy.Clip(e.value))
	case yamlKeyType:
		return fmt.Sprintf("line %d: key is not a string", e.line)
	case yamlMergeKey:
		return fmt.Sprintf("line %d: merge keys are not supported", e.line)
	case yamlNonJSON:
		return fmt.Sprintf("line %d: %s is not representable in JSON", e.line, e.value)
	case yamlNumberLength:
		return fmt.Sprintf("line %d: number longer than %d characters", e.line, e.limit)
	}
	return fmt.Sprintf("unknown YAML error kind %d", e.kind)
}

func (e *yamlError) Unwrap() error { return e.cause }
