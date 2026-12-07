// Reading a description file into one bounded JSON value, whatever its format.

package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// Format is the syntax a description is written in.
type Format string

const (
	JSON Format = "json"
	YAML Format = "yaml"
)

// MaxSpecBytes is the largest description accepted, checked before parsing:
// 16 times policy.MaxPolicyBytes, the largest policy the import can write,
// as a description also carries text, examples and response schemas the
// policy drops.
const MaxSpecBytes = 16 * policy.MaxPolicyBytes

var errSpecSize = errors.New("the description is larger")

type importError struct {
	code string
	err  error
}

func (e importError) Error() string { return e.err.Error() }

func (e importError) Unwrap() error { return e.err }

const (
	codeVersion   = "openapi"
	codeRoot      = "object"
	codeInfo      = "info"
	codeUpstream  = "upstream"
	codeAPI       = "api"
	codeBodyLimit = "max-body-bytes"
)

// formatOf chooses the format from the file extension alone.
func formatOf(path string) (Format, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return JSON, nil
	case ".yaml", ".yml":
		return YAML, nil
	}
	return "", errors.New("unsupported file type: use .json, .yaml or .yml")
}

// decode returns a description of at most MaxSpecBytes as maps, slices,
// json.Number, strings, booleans and nil. YAML is converted and then re-read
// through the same bounded JSON decoder, so both formats pass one gate: valid
// UTF-8, unique member names, bounded numbers and nesting at most
// policy.MaxJSONDepth.
func decode(data []byte, format Format) (any, error) {
	if len(data) > MaxSpecBytes {
		return nil, fmt.Errorf("%w than %d MiB", errSpecSize, MaxSpecBytes>>20)
	}
	switch format {
	case JSON:
	case YAML:
		value, err := readYAML(data)
		if err != nil {
			return nil, err
		}
		if data, err = json.Marshal(value); err != nil {
			return nil, fmt.Errorf("the description cannot be converted to JSON: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported description format %q", format)
	}
	// Every value takes at least one byte, so the size limit bounds the
	// value count; each schema is held to policy.MaxJSONValues later.
	value, reason := policy.DecodeBounded(data, policy.MaxJSONDepth, MaxSpecBytes)
	if reason != "" {
		return nil, importError{code: reason, err: fmt.Errorf("the description is not accepted: %s", reason)}
	}
	return value, nil
}
