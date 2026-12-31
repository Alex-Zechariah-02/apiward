// Leaving a request's record out of a search before the full decoding: the
// members the reader has already read, and the subject and operation the line
// shows plainly, can put the record outside the filter on their own.

package monitor

import (
	"bytes"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// outside reports whether l's members prove the record does not match query.
// A record it cannot judge returns false and is decoded whole.
func outside(l *audit.Line, query Query) bool {
	if l.RequestID == "" {
		return false // a damaged record is decoded so the search counts it
	}
	if !query.from.IsZero() && l.Time.Before(query.from) {
		return true
	}
	if !query.to.IsZero() && !l.Time.Before(query.to) {
		return true
	}
	if query.subject != "" {
		if value, ok := member(l.Text, `"subject":`); ok && string(value) != query.subject {
			return true
		}
	}
	if query.operation != "" {
		if value, ok := member(l.Text, `"operation":`); ok && string(value) != query.operation {
			return true
		}
	}
	return false
}

// member returns the text value of the member whose quoted name and colon are
// name, when text shows it plainly: the line holds no escape, name occurs once,
// a comma or an opening brace stands before it and a quote follows it. Any other
// shape leaves the member unproven and reports false.
func member(text []byte, name string) ([]byte, bool) {
	before, after, found := bytes.Cut(text, []byte(name))
	if !found || bytes.Contains(after, []byte(name)) || bytes.IndexByte(text, '\\') >= 0 {
		return nil, false
	}
	if !bytes.HasSuffix(before, []byte(",")) && !bytes.HasSuffix(before, []byte("{")) {
		return nil, false
	}
	rest, quoted := bytes.CutPrefix(after, []byte(`"`))
	value, _, ended := bytes.Cut(rest, []byte(`"`))
	return value, quoted && ended
}
