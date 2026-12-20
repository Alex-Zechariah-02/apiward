// Package policytest holds the request cases both the gateway and Fetch's
// built-in protection must answer alike: each vector is one request input
// and the answer a correct pipeline gives it. It imports no gateway
// package, so each side can check itself against the same corpus.
package policytest

import (
	"strings"
	"time"
)

// Target is a request path and whether it is canonical; a path that is not
// canonical is refused before routing.
type Target struct {
	Target    string
	Canonical bool
}

// Body is a request body case: Media is the Content-Type fields, Data the
// payload, MediaOK whether the fields select the JSON body check and Reason
// the check's refusal. Reason "" means the body is accepted.
type Body struct {
	Name    string
	Media   []string
	Data    string
	MediaOK bool
	Reason  string
}

// Token is a bearer token's validity times: Exp and NotBefore are the "exp"
// and "nbf" offsets from the check time, HasNotBefore whether "nbf" is
// present, and Reason the refusal. Reason "" means the token is accepted.
type Token struct {
	Name         string
	Exp          time.Duration
	NotBefore    time.Duration
	HasNotBefore bool
	Reason       string
}

// Ceiling is a declared body length case: Limit the operation's ceiling,
// Length the declared length and Fits whether the length is admitted under
// both the limit and the global ceiling.
type Ceiling struct {
	Name   string
	Limit  int64
	Length int64
	Fits   bool
}

// Connection is a nominated-field case: Fields is the Connection field
// values of a request, Body whether the operation declares a body schema,
// and Refused whether the request is refused with connection_nominated.
type Connection struct {
	Name    string
	Fields  []string
	Body    bool
	Refused bool
}

// Upgrade is a protocol-version case: a request of protocol version
// 1.Minor whose Upgrade field is Value ("" for none); Refused reports
// that the request is refused at ingress.
type Upgrade struct {
	Name    string
	Minor   int
	Value   string
	Refused bool
}

// Targets returns the path vectors: the canonical paths first, then the
// refused ones.
func Targets() []Target {
	return []Target{
		{"/orders", true},
		{"/orders/", true},
		{"/", true},
		{"/a/.hidden", true},
		{"/a/...", true},
		{"/a%41b", true},
		{"/a//b", false},
		{"/a/./b", false},
		{"/a/../b", false},
		{"/a/.", false},
		{"/a/%2e%2e/b", false},
		{"/a/%2E/b", false},
		{"/a%2fb", false},
		{"/a%2Fb", false},
		{"/a%5cb", false},
		{"/a%5Cb", false},
		{"/a%00b", false},
		{"/a/%25", false},
	}
}

// Bodies returns the Content-Type vectors first (payload {}, MediaOK the
// media check's answer), then the JSON vectors (media application/json,
// Reason the decoder's).
func Bodies() []Body {
	return []Body{
		{"media plain", []string{"application/json"}, "{}", true, ""},
		{"media case variant", []string{"Application/JSON"}, "{}", true, ""},
		{"media charset utf-8", []string{"application/json; charset=utf-8"}, "{}", true, ""},
		{"media charset compact", []string{"application/json;charset=UTF-8"}, "{}", true, ""},
		{"media charset quoted", []string{`application/json; charset="utf-8"`}, "{}", true, ""},
		{"media absent", nil, "{}", false, ""},
		{"media empty", []string{""}, "{}", false, ""},
		{"media repeated field", []string{"application/json", "application/json"}, "{}", false, ""},
		{"media charset latin1", []string{"application/json; charset=latin1"}, "{}", false, ""},
		{"media charset utf-16", []string{"application/json; charset=utf-16"}, "{}", false, ""},
		{"media boundary", []string{"application/json; boundary=x"}, "{}", false, ""},
		{"media charset repeated", []string{"application/json; charset=utf-8; charset=utf-8"}, "{}", true, ""},
		{"media charset conflict", []string{"application/json; charset=utf-8; charset=latin1"}, "{}", false, ""},
		{"media charset conflict order", []string{"application/json; charset=latin1; charset=utf-8"}, "{}", false, ""},
		{"media empty parameter", []string{"application/json;;"}, "{}", false, ""},
		{"media two types", []string{"application/json, text/plain"}, "{}", false, ""},
		{"media text json", []string{"text/json"}, "{}", false, ""},
		{"media text plain", []string{"text/plain"}, "{}", false, ""},
		{"media form urlencoded", []string{"application/x-www-form-urlencoded"}, "{}", false, ""},
		{"media patch", []string{"application/json-patch+json"}, "{}", false, ""},
		{"media problem", []string{"application/problem+json"}, "{}", false, ""},
		{"media multipart", []string{"multipart/form-data; boundary=x"}, "{}", false, ""},
		{"object", []string{"application/json"}, `{"a":1}`, true, ""},
		{"repeated member", []string{"application/json"}, `{"a":1,"a":2}`, true, "duplicate_member"},
		{"second value", []string{"application/json"}, `{} {}`, true, "trailing_data"},
		{"truncated", []string{"application/json"}, `{"a":`, true, "malformed_json"},
		{"invalid UTF-8", []string{"application/json"}, "\"\xff\"", true, "invalid_encoding"},
		{"lone high surrogate", []string{"application/json"}, `"\ud800"`, true, "invalid_encoding"},
		{"nesting at the bound", []string{"application/json"}, strings.Repeat("[", 16) + strings.Repeat("]", 16), true, ""},
		{"nesting above the bound", []string{"application/json"}, strings.Repeat("[", 17) + strings.Repeat("]", 17), true, "limit_exceeded"},
		{"values at the bound", []string{"application/json"}, "[" + strings.TrimSuffix(strings.Repeat("0,", 4095), ",") + "]", true, ""},
		{"values above the bound", []string{"application/json"}, "[" + strings.TrimSuffix(strings.Repeat("0,", 4096), ",") + "]", true, "limit_exceeded"},
		{"long number", []string{"application/json"}, "1" + strings.Repeat("0", 999), true, "number_not_comparable"},
	}
}

// Tokens returns the validity-time vectors: Exp and NotBefore are offsets
// from the check time under the default leeway of 60 seconds.
func Tokens() []Token {
	return []Token{
		{"valid", 10 * time.Minute, 0, false, ""},
		{"expired within the skew", -59 * time.Second, 0, false, ""},
		{"expired by the skew", -60 * time.Second, 0, false, "expired"},
		{"expired past the skew", -61 * time.Second, 0, false, "expired"},
		{"not yet valid within the skew", 10 * time.Minute, 59 * time.Second, true, ""},
		{"not yet valid at the skew", 10 * time.Minute, 60 * time.Second, true, ""},
		{"not yet valid past the skew", 10 * time.Minute, 61 * time.Second, true, "not_yet_valid"},
	}
}

// Ceilings returns the body length vectors under the default global ceiling
// of 16384 bytes.
func Ceilings() []Ceiling {
	return []Ceiling{
		{"at the limit", 1024, 1024, true},
		{"past the limit", 1024, 1025, false},
		{"at the global ceiling", 32768, 16384, true},
		{"past the global ceiling", 32768, 16385, false},
	}
}

// Connections returns the Connection-field vectors: Refused is the
// connection_nominated answer.
func Connections() []Connection {
	return []Connection{
		{"content type named", []string{"Content-Type"}, true, true},
		{"content type lower case", []string{"content-type"}, true, true},
		{"content type among others", []string{"keep-alive, Content-Type"}, true, true},
		{"content type in a second field", []string{"keep-alive", "Content-Type"}, true, true},
		{"content type padded", []string{" Content-Type "}, true, true},
		{"content type without a body schema", []string{"Content-Type"}, false, false},
		{"other field named", []string{"keep-alive"}, true, false},
		{"close", []string{"close"}, true, false},
		{"no connection field", nil, true, false},
		{"empty elements", []string{" , "}, true, false},
	}
}

// Upgrades returns the Upgrade-field vectors by protocol minor version:
// Refused is the ingress answer.
func Upgrades() []Upgrade {
	return []Upgrade{
		{"HTTP/1.0 with Upgrade", 0, "websocket", false},
		{"HTTP/1.1 with Upgrade", 1, "websocket", true},
		{"HTTP/1.0 without Upgrade", 0, "", false},
		{"HTTP/1.1 without Upgrade", 1, "", false},
	}
}
