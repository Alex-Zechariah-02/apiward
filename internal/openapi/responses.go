// The answers the gateway itself gives for an exported operation.

package openapi

import "github.com/Alex-Zechariah-02/apiward/internal/policy"

// responses lists the answers the gateway gives for op itself: its refusals
// before the service sees the request, its own failure, and its answers when
// the service gives none; the service's own answer is the default.
func responses(op policy.Operation) map[string]any {
	// The schema is built per call: a package-level map would let a caller's
	// change to one description reach every later export.
	schema := map[string]any{"type": "object", "required": []any{"error", "request_id"},
		"properties": map[string]any{"error": map[string]any{"type": "string"}, "request_id": map[string]any{"type": "string"}}}
	refusal := func(text string) map[string]any {
		return map[string]any{"description": text, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	out := map[string]any{
		"default": map[string]any{"description": "The service's answer, passed through."},
		"400":     refusal("Refused by the gateway: the path (a control character in a segment included), a declared header or the body breaks the endpoint's rules."),
		"403":     refusal("Refused by the gateway: the endpoint or the client address is not allowed, or the caller's account is blocked or lacks the permission."),
		"429":     refusal("Refused by the gateway: the endpoint's rate limit, or a temporary rule's, was reached."),
		"500":     refusal("The gateway failed while it handled the request."),
		"502":     refusal("The gateway got no usable answer from the service."),
		"503":     refusal("The gateway could not decide on or record the request, or the service is out of rotation or not configured."),
		"504":     refusal("The service did not answer within the gateway's upstream timeout."),
	}
	if op.Auth == policy.AuthRequired {
		out["401"] = refusal("Refused by the gateway: no valid bearer token.")
	}
	if op.Body != nil {
		out["413"] = refusal("Refused by the gateway: the body is larger than the endpoint allows.")
		out["415"] = refusal("Refused by the gateway: the body is not application/json, or has a content coding.")
	}
	return out
}
