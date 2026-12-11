// The operation-level x-apiward-* extensions a description may carry back from an export.

package openapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// CodeExtension refuses an operation whose x-apiward-* member is unknown or invalid.
const CodeExtension = "EXTENSION_INVALID"

// The operation-level x-apiward-* members an export writes and the import reads.
const (
	targetExtension   = "x-apiward-target"
	accessExtension   = "x-apiward-access"
	rolesExtension    = "x-apiward-roles"
	rateExtension     = "x-apiward-rate"
	maxBytesExtension = "x-apiward-max-bytes"
)

// knownExtension reports whether name is an operation member the import reads;
// any other x-apiward-* member is refused rather than ignored.
func knownExtension(name string) bool {
	switch name {
	case targetExtension, accessExtension, rolesExtension, rateExtension, maxBytesExtension, policy.WhenExtension:
		return true
	}
	return false
}

// extensions applies the operation's x-apiward-* members to the candidate,
// whose target and widened flag targetOf has already set.
func (m *mapper) extensions(object map[string]any, c *candidate) *refusal {
	for _, name := range sortedKeys(object) {
		if strings.HasPrefix(name, "x-apiward-") && !knownExtension(name) {
			return refuse(CodeExtension, name, "The member %s is not known.", policy.Clip(name))
		}
	}
	if value, present := object[targetExtension]; present {
		if target, isText := value.(string); !isText || target != c.op.Target {
			return refuse(CodeExtension, targetExtension, targetExtension+" must be %s for this path.", policy.Clip(c.op.Target))
		}
		if c.widened {
			c.widened = false
			c.entry.Note = "matches deeper paths too, as " + targetExtension + " states"
		}
	}
	if value, present := object[accessExtension]; present {
		text, isText := value.(string)
		access := policy.Access(text)
		if !isText || access != policy.AccessAllow && access != policy.AccessDeny {
			return refuse(CodeExtension, accessExtension, accessExtension+" must be allow or deny.")
		}
		c.op.Access = access
	}
	if value, present := object[rateExtension]; present {
		rate, refused := rateOf(value)
		if refused != nil {
			return refused
		}
		c.op.Rate = rate
	}
	if value, present := object[maxBytesExtension]; present {
		number, isNumber := value.(json.Number)
		size, err := number.Int64()
		if !isNumber || err != nil || size < 1 || size > policy.MaxBodyLimit {
			return refuse(CodeExtension, maxBytesExtension, maxBytesExtension+" must be an integer from 1 to %d.", policy.MaxBodyLimit)
		}
		c.maxBytes = size
	}
	if value, present := object[policy.WhenExtension]; present {
		when, refused := whenOf(value)
		if refused != nil {
			return refused
		}
		c.op.When = when
	}
	if value, present := object[rolesExtension]; present {
		if m.options.WithPermits {
			return rolesOf(value, c)
		}
		c.changed = append(c.changed, Changed{Operation: c.op.ID, Field: rolesExtension,
			Note: "Not applied: the description names the roles permitted to call it; --with-permits adds them as permits."})
	}
	return nil
}

// apiField is one API setting a description's root members carry: the
// extension name, the name a report calls it, whether the value is an
// object, and access to the API's field.
type apiField struct {
	extension string
	name      string
	object    bool
	field     func(*policy.API) any
}

func apiFields() []apiField {
	return []apiField{
		{policy.ForwardExtension, "forward", true, func(api *policy.API) any { return &api.Forward }},
		{policy.CORSExtension, "cors", true, func(api *policy.API) any { return &api.CORS }},
		{policy.ResponseHeadersExtension, "response_headers", true, func(api *policy.API) any { return &api.ResponseHeaders }},
		{policy.AddressesExtension, "allow_addresses", false, func(api *policy.API) any { return &api.AllowAddresses }},
	}
}

// fieldValue is the API member a row's accessor points at, for reading.
func fieldValue(api *policy.API, accessor func(*policy.API) any) reflect.Value {
	return reflect.ValueOf(accessor(api)).Elem()
}

var errSettingShape = errors.New("must have the form of the API's member in a policy")

// settingsOf reads the root members that carry an API's settings
// (x-apiward-forward, -cors, -response-headers, -addresses) into an API
// without ID or upstream, each with exactly the policy's members; the
// compiler checks the values.
func settingsOf(root map[string]any) (policy.API, error) {
	var api policy.API
	known := make([]string, 0, len(apiFields()))
	for _, member := range apiFields() {
		known = append(known, member.extension)
	}
	// A misspelt member would otherwise drop its setting silently.
	for _, name := range sortedKeys(root) {
		if strings.HasPrefix(name, "x-apiward-") && !slices.Contains(known, name) {
			return policy.API{}, errors.New("the root member " + policy.Clip(name) + " is not known")
		}
	}
	for _, member := range apiFields() {
		value, present := root[member.extension]
		if !present {
			continue
		}
		refused := fmt.Errorf("%s %w", member.extension, errSettingShape)
		_, object := value.(map[string]any)
		_, list := value.([]any)
		if member.object && !object || !member.object && !list {
			return policy.API{}, refused
		}
		data, err := json.Marshal(value)
		// A setting nests at most two levels, so three refuses any deeper value.
		if err != nil || policy.CheckMembers(data, 3) != nil || policy.DecodeStrict(data, member.field(&api)) != nil {
			return policy.API{}, refused
		}
	}
	return api, nil
}

// rateOf reads a rate rule with exactly the policy's members; the
// compiler checks its values.
func rateOf(value any) (*policy.RateRule, *refusal) {
	refused := refuse(CodeExtension, rateExtension, rateExtension+" must be {algorithm, count, window_seconds, key} as in a policy.")
	if _, isObject := value.(map[string]any); !isObject {
		return nil, refused
	}
	data, err := json.Marshal(value)
	// A rate rule is a flat object, so one level is all it needs.
	if err != nil || policy.CheckMembers(data, 1) != nil {
		return nil, refused
	}
	var rate policy.RateRule
	if policy.DecodeStrict(data, &rate) != nil {
		return nil, refused
	}
	return &rate, nil
}

// whenOf reads conditions with exactly the policy's members; the compiler
// checks their values. They are checked as the member "when", so the name
// rules apply inside its header list as in a policy.
func whenOf(value any) (*policy.When, *refusal) {
	refused := refuse(CodeExtension, policy.WhenExtension, "%s must be {hosts, headers} as in a policy.", policy.WhenExtension)
	if _, isObject := value.(map[string]any); !isObject {
		return nil, refused
	}
	data, err := json.Marshal(map[string]any{"when": value})
	var holder struct {
		When policy.When `json:"when"`
	}
	// A condition nests three levels, so four counts the holder object.
	if err != nil || policy.CheckMembers(data, 4) != nil || policy.DecodeStrict(data, &holder) != nil {
		return nil, refused
	}
	return &holder.When, nil
}

// rolesOf reads the roles permitted to the operation: distinct identifiers.
func rolesOf(value any, c *candidate) *refusal {
	list, isList := value.([]any)
	if !isList {
		return refuse(CodeExtension, rolesExtension, rolesExtension+" must be a list of role identifiers.")
	}
	c.roles = []string{}
	for _, item := range list {
		role, isText := item.(string)
		if !isText || policy.CheckID(role, "role") != nil || slices.Contains(c.roles, role) {
			return refuse(CodeExtension, rolesExtension, rolesExtension+" must list distinct valid role identifiers.")
		}
		c.roles = append(c.roles, role)
	}
	return nil
}
