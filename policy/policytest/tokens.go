// Token and content-coding cases: the header members, the claims and the
// Content-Encoding fields that both protected modes answer alike.

package policytest

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Header is a token header case: Members is the header's JSON text. The only
// trusted key has the ID "k1". Reason "" means the header is accepted.
type Header struct {
	Name    string
	Members string
	Reason  string
}

// Claim is a token payload case. Payload is the claims' JSON text. An
// accepted payload, with Reason "", names its Subject and its Roles in order.
type Claim struct {
	Name    string
	Payload string
	Subject string
	Roles   []string
	Reason  string
}

// Coding is a Content-Encoding case: Fields is the request's field values,
// and Accepted whether a JSON body with them is read.
type Coding struct {
	Name     string
	Fields   []string
	Accepted bool
}

// Headers returns the token header cases.
func Headers() []Header {
	kid := func(length int) string { return `{"alg":"RS256","kid":"` + strings.Repeat("k", length) + `"}` }
	return []Header{
		{"every member", `{"alg":"RS256","kid":"k1","typ":"JWT"}`, ""},
		{"no type", `{"alg":"RS256","kid":"k1"}`, ""},
		{"type in lower case", `{"alg":"RS256","kid":"k1","typ":"jwt"}`, ""},
		{"null", `null`, "malformed_credential"},
		{"an array", `[]`, "malformed_credential"},
		{"not JSON", `{"alg"`, "malformed_credential"},
		{"repeated member", `{"alg":"RS256","alg":"RS256","kid":"k1"}`, "malformed_credential"},
		{"no algorithm", `{"kid":"k1"}`, "unsupported_header"},
		{"algorithm none", `{"alg":"none","kid":"k1"}`, "unsupported_header"},
		{"algorithm in lower case", `{"alg":"rs256","kid":"k1"}`, "unsupported_header"},
		{"another algorithm", `{"alg":"ES256","kid":"k1"}`, "unsupported_header"},
		{"no key ID", `{"alg":"RS256"}`, "unsupported_header"},
		{"empty key ID", `{"alg":"RS256","kid":""}`, "unsupported_header"},
		{"key ID as a number", `{"alg":"RS256","kid":1}`, "unsupported_header"},
		{"key ID with a space", `{"alg":"RS256","kid":"k 1"}`, "unsupported_header"},
		{"key ID outside ASCII", `{"alg":"RS256","kid":"ké"}`, "unsupported_header"},
		{"another key ID", `{"alg":"RS256","kid":"k2"}`, "unknown_kid"},
		{"key ID over the ID bound", kid(65), "unknown_kid"},
		{"key ID at the header bound", kid(256), "unknown_kid"},
		{"key ID over the header bound", kid(257), "unsupported_header"},
		{"another type", `{"alg":"RS256","kid":"k1","typ":"at+jwt"}`, "unsupported_header"},
		{"type as a number", `{"alg":"RS256","kid":"k1","typ":1}`, "unsupported_header"},
		{"critical members", `{"alg":"RS256","kid":"k1","crit":["exp"]}`, "unsupported_header"},
		{"key location", `{"alg":"RS256","kid":"k1","jku":"https://keys.test"}`, "unsupported_header"},
		{"embedded key", `{"alg":"RS256","kid":"k1","jwk":{}}`, "unsupported_header"},
	}
}

// lastSecond is 9999-12-31T23:59:59Z, the latest time a claim may name.
const lastSecond = 253402300799

// Claims returns the payload cases of a token for issuer and audience, read
// at now. Each case is an accepted token with the named change.
func Claims(issuer, audience string, now time.Time) []Claim {
	// change maps a claim to its JSON text; "" leaves the claim out.
	type change = map[string]string
	payload := func(changes change) string {
		claims := change{
			"iss": strconv.Quote(issuer),
			"aud": strconv.Quote(audience),
			"sub": `"user-1"`,
			"exp": strconv.FormatInt(now.Add(10*time.Minute).Unix(), 10),
		}
		maps.Copy(claims, changes)
		members := []string{}
		for _, name := range slices.Sorted(maps.Keys(claims)) {
			if claims[name] != "" {
				members = append(members, strconv.Quote(name)+":"+claims[name])
			}
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	accepted := func(name string, changes change, subject string, roles ...string) Claim {
		return Claim{Name: name, Payload: payload(changes), Subject: subject, Roles: roles}
	}
	refused := func(name string, changes change, reason string) Claim {
		return Claim{Name: name, Payload: payload(changes), Reason: reason}
	}
	// numbered returns count role IDs in order.
	numbered := func(count int) []string {
		roles := make([]string, count)
		for i := range roles {
			roles[i] = fmt.Sprintf("R%02d", i)
		}
		return roles
	}
	list := func(items []string) string {
		quoted := make([]string, len(items))
		for i, item := range items {
			quoted[i] = strconv.Quote(item)
		}
		return "[" + strings.Join(quoted, ",") + "]"
	}
	// A foreign value differs from the trusted one, whatever that is.
	foreignIssuer, foreignAudience := strconv.Quote(issuer+"-other"), strconv.Quote(audience+"-other")
	longest := strings.Repeat("s", 128)
	role := strings.Repeat("r", 64)
	return []Claim{
		accepted("no roles", nil, "user-1"),
		accepted("roles out of order and repeated", change{"roles": `["b","a","b"]`}, "user-1", "a", "b"),
		accepted("audience in a list", change{"aud": list([]string{audience + "-other", audience})}, "user-1"),
		accepted("subject at the bound", change{"sub": strconv.Quote(longest)}, longest),
		accepted("role at the bound", change{"roles": list([]string{role})}, "user-1", role),
		accepted("roles at the bound", change{"roles": list(numbered(64))}, "user-1", numbered(64)...),
		accepted("last expiry", change{"exp": strconv.Itoa(lastSecond)}, "user-1"),
		{Name: "null payload", Payload: "null", Reason: "invalid_claims"},
		{Name: "repeated claim", Payload: `{"sub":"a",` + payload(nil)[1:], Reason: "invalid_claims"},
		refused("no subject", change{"sub": ""}, "invalid_claims"),
		refused("empty subject", change{"sub": `""`}, "invalid_claims"),
		refused("subject as a number", change{"sub": "1"}, "invalid_claims"),
		refused("subject with a space", change{"sub": `"user 1"`}, "invalid_claims"),
		refused("subject outside ASCII", change{"sub": `"usér"`}, "invalid_claims"),
		refused("subject over the bound", change{"sub": strconv.Quote(longest + "s")}, "invalid_claims"),
		refused("no expiry", change{"exp": ""}, "invalid_claims"),
		refused("null expiry", change{"exp": "null"}, "invalid_claims"),
		refused("expiry as text", change{"exp": `"1"`}, "invalid_claims"),
		refused("negative expiry", change{"exp": "-1"}, "invalid_claims"),
		refused("expiry over the last second", change{"exp": strconv.Itoa(lastSecond + 1)}, "invalid_claims"),
		refused("null start", change{"nbf": "null"}, "invalid_claims"),
		refused("start as text", change{"nbf": `"1"`}, "invalid_claims"),
		refused("no issuer", change{"iss": ""}, "invalid_claims"),
		refused("another issuer", change{"iss": foreignIssuer}, "wrong_issuer"),
		refused("no audience", change{"aud": ""}, "invalid_claims"),
		refused("another audience", change{"aud": foreignAudience}, "wrong_audience"),
		refused("empty audience list", change{"aud": "[]"}, "wrong_audience"),
		refused("number in the audience list", change{"aud": `[` + strconv.Quote(audience) + `,1]`}, "invalid_claims"),
		refused("null roles", change{"roles": "null"}, "invalid_claims"),
		refused("roles as text", change{"roles": `"a"`}, "invalid_claims"),
		refused("number in the roles", change{"roles": `["a",1]`}, "invalid_claims"),
		refused("empty role", change{"roles": `[""]`}, "invalid_claims"),
		refused("role that starts with a dash", change{"roles": `["-a"]`}, "invalid_claims"),
		refused("role with a slash", change{"roles": `["a/b"]`}, "invalid_claims"),
		refused("role over the bound", change{"roles": list([]string{role + "r"})}, "invalid_claims"),
		refused("roles over the bound", change{"roles": list(numbered(65))}, "invalid_claims"),
		refused("another issuer and a wrong role", change{"iss": foreignIssuer, "roles": `["-a"]`}, "wrong_issuer"),
		refused("another audience and a wrong role", change{"aud": foreignAudience, "roles": `["-a"]`}, "wrong_audience"),
		refused("expired with a wrong role", change{"exp": "1", "roles": `["-a"]`}, "invalid_claims"),
	}
}

// Codings returns the Content-Encoding cases.
func Codings() []Coding {
	return []Coding{
		{"no field", nil, true},
		{"identity", []string{"identity"}, true},
		{"identity in capitals", []string{"IDENTITY"}, true},
		{"identity padded", []string{" identity "}, true},
		{"empty field", []string{""}, false},
		{"gzip", []string{"gzip"}, false},
		{"identity twice", []string{"identity", "identity"}, false},
		{"identity in a list", []string{"identity, identity"}, false},
	}
}
