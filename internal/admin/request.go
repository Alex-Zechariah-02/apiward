// Admin API request decoding, preconditions and paging.

package admin

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

// decodeBody reads a bounded JSON request body into value. It refuses another
// media type, an oversized body, repeated or non-lowercase members, unknown
// fields and trailing data, and answers the request itself when it does.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, value any) bool {
	return decodeBodyWith(w, r, limit, value, nil)
}

// decodeBodyWith is decodeBody for a body whose policy can carry settings of modules.
func decodeBodyWith(w http.ResponseWriter, r *http.Request, limit int64, value any, modules *module.Registry) bool {
	if !policy.IsJSONMedia(r.Header.Values("Content-Type")) {
		adminError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		adminError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "")
		return false
	}
	// DecodeStrict lets a body nest two levels deeper than a policy and refuses deeper before decoding.
	if err != nil || policy.DecodeStrictWith(body, value, modules) != nil {
		adminError(w, http.StatusBadRequest, "bad_request", "")
		return false
	}
	return true
}

// ifMatch reads the required policy precondition "r<N>". It answers 428 when
// it is missing and 400 when it is malformed.
func ifMatch(w http.ResponseWriter, r *http.Request) (sql.NullInt64, bool) {
	values := r.Header.Values("If-Match")
	if len(values) == 0 {
		adminError(w, http.StatusPreconditionRequired, "precondition_required", "")
		return sql.NullInt64{}, false
	}
	revision, ok := parseETag(values[0])
	if len(values) != 1 || !ok {
		adminError(w, http.StatusBadRequest, "bad_request", "if_match")
		return sql.NullInt64{}, false
	}
	return sql.NullInt64{Int64: revision, Valid: true}, true
}

var blockTag = regexp.MustCompile(`^"[0-9A-Fa-f]+"$`)

// unblock binds the single reviewed tag to the receipt. A nil pointer
// encodes as JSON null, preserving the digest of unconditional deletes.
func (s *Server) unblock(w http.ResponseWriter, r *http.Request, who caller, key, kind, target string) (store.TransitionRecord, *string, bool) {
	var match *string
	values := r.Header.Values("If-Match")
	if len(values) != 0 {
		if len(values) != 1 || !blockTag.MatchString(values[0]) {
			adminError(w, http.StatusBadRequest, "bad_request", "if_match")
			return store.TransitionRecord{}, nil, false
		}
		match = &values[0]
	}
	t, ok := s.transition(w, r, who, key, kind, target, sql.NullInt64{}, match)
	return t, match, ok
}

// policyETag is the entity tag of a policy revision: "r<N>".
func policyETag(revision int64) string { return fmt.Sprintf(`"r%d"`, revision) }

// parseETag reads the revision of an entity tag that policyETag writes; any
// other form, including a non-canonical number, is refused.
func parseETag(tag string) (int64, bool) {
	text, ok := strings.CutPrefix(tag, `"r`)
	text, closed := strings.CutSuffix(text, `"`)
	revision, err := strconv.ParseInt(text, 10, 64)
	if !ok || !closed || err != nil || revision < 0 || strconv.FormatInt(revision, 10) != text {
		return 0, false
	}
	return revision, true
}

func idempotencyKey(w http.ResponseWriter, r *http.Request) (string, bool) {
	values := r.Header.Values("Idempotency-Key")
	valid := len(values) == 1 && len(values[0]) >= minKeyLength && len(values[0]) <= maxKeyLength
	for i := 0; valid && i < len(values[0]); i++ {
		ch := values[0][i]
		valid = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
	}
	if !valid {
		adminError(w, http.StatusBadRequest, "bad_request", "idempotency_key")
		return "", false
	}
	return values[0], true
}

// transition names a mutation by its administrator and idempotency key, so
// two administrators can never collide and a retry finds its own record. A
// payload that cannot be digested is answered 503 and reported false.
func (s *Server) transition(w http.ResponseWriter, r *http.Request, who caller, key, kind, target string, expected sql.NullInt64, payload any) (store.TransitionRecord, bool) {
	digest, err := store.Digest(kind, target, expected, payload)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return store.TransitionRecord{}, false
	}
	return store.TransitionRecord{
		ID:       store.IDAdmin.ID(who.admin.Name, key),
		Kind:     kind,
		Actor:    who.admin.Name,
		Target:   target,
		Expected: expected,
		Digest:   digest,
	}, true
}

// page reads the list parameters: limit (1 to 100) and an optional cursor.
// Any other parameter is refused, except those named in extra, which the
// caller reads and checks in the query page returns; every parameter may
// appear only once. A query that does not parse is refused too: URL.Query
// would drop its malformed pairs, and the listing would then answer for
// parameters the client never meant.
func page(w http.ResponseWriter, r *http.Request, extra ...string) (string, int, url.Values, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	valid := err == nil && knownQuery(query, append([]string{"limit", "after"}, extra...)...)
	limit, after := 0, ""
	if valid {
		limit, valid = pageLimit(query)
	}
	if valid {
		after, valid = pageCursor(query)
	}
	if !valid {
		adminError(w, http.StatusBadRequest, "bad_request", "page")
		return "", 0, nil, false
	}
	return after, limit, query, true
}

// pageLimit reads limit from query, whose names knownQuery has checked: a
// canonical decimal from 1 to maxPageSize, defaultPageSize when omitted. A
// present but empty or non-canonical value is refused.
func pageLimit(query url.Values) (int, bool) {
	return boundedNumber(query, "limit", defaultPageSize, maxPageSize)
}

// boundedNumber reads the member name of query, whose names knownQuery has
// checked, as a plain decimal number from 1 to high; omitted, it is def.
func boundedNumber(query url.Values, name string, def, high int) (int, bool) {
	if !query.Has(name) {
		return def, true
	}
	text := query.Get(name)
	n, err := strconv.Atoi(text)
	return n, err == nil && n >= 1 && n <= high && strconv.Itoa(n) == text
}

// pageCursor reads after from query, whose names knownQuery has checked:
// empty when omitted; a present but empty value is refused.
func pageCursor(query url.Values) (string, bool) {
	if !query.Has("after") {
		return "", true
	}
	text := query.Get("after")
	return text, text != ""
}

// lookahead trims rows, read with one row beyond limit, to the page, and
// names the next cursor from the page's last item only when another row
// exists.
func lookahead[T any](rows []T, limit int, cursor func(T) int64) ([]T, string) {
	if len(rows) <= limit {
		return rows, ""
	}
	page := rows[:limit]
	return page, strconv.FormatInt(cursor(page[limit-1]), 10)
}

func numericCursor(w http.ResponseWriter, after string) (int64, bool) {
	if after == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(after, 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != after {
		adminError(w, http.StatusBadRequest, "bad_request", "page")
		return 0, false
	}
	return n, true
}

func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	text := r.PathValue("id")
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != text {
		adminError(w, http.StatusNotFound, "not_found", "")
		return 0, false
	}
	return n, true
}

type list struct {
	Items any    `json:"items"`
	Next  string `json:"next,omitempty"`
}
