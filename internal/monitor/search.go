// Security log queries, cursors and results.

package monitor

import (
	"encoding/json"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

const (
	// securityLogWindow bounds the bytes read from disk at once; a page reads
	// at most PageScan bytes and an export ExportScan, so every answer ends in
	// bounded time and memory however large the files. A window holds at
	// least 64 records of the largest size (audit.MaxRecordBytes); a page
	// reads four windows; an export reads four audit files of the default
	// size (audit.DefaultAuditBytes) and lists at most as many requests as
	// the live window keeps by default (policy.DefaultWindow).
	securityLogWindow = 4 << 20
	// firstWindow is what a file is read by at first, then twice as much each time:
	// the newest page needs little.
	firstWindow = 4 * audit.MaxRecordBytes
	PageScan    = 16 << 20
	ExportScan  = 256 << 20
	ExportRows  = 10000
)

// Query holds the filters of one search. Empty filters match all.
type Query struct {
	Filter
	from, to time.Time
}

// decodeRecord decodes a request's record into event; one without a request ID is
// unreadable.
func decodeRecord(line []byte, event *audit.Event) bool {
	*event = audit.Event{}
	if err := json.Unmarshal(line, event); err != nil {
		return false
	}
	return event.RequestID != ""
}

// Cursor is where a search stopped: lines before Offset in File are still to
// be read, all of them when it is -1. First is the ID of the file's first
// record, or a digest in place of an ID, which proves the file after it has moved
// or a different one has taken its place. A rotation renames the active file, so a cursor to that
// one also holds the file rotated before it in Prior. Archived is the folder of
// a rotated file.
// Gap says that the search has found files missing so far, or a part of the log
// that does not count.
type Cursor struct {
	File     string `json:"f"`
	First    string `json:"i"`
	Offset   int64  `json:"o"`
	Prior    string `json:"p,omitempty"`
	Archived bool   `json:"a,omitempty"`
	Gap      bool   `json:"g,omitempty"`
}

type Result struct {
	Items    []RequestView
	Next     *Cursor
	Searched []string
	Missing  []string
	// Gap reports a part of the log that does not count, as it is damaged, contradicted
	// or too large for a page to judge, and what earlier pages of this search found
	// missing.
	Gap bool
	// Unlisted reports an archive folder that could not be listed, or that is
	// not the one the log uses: the archive may hold files that Missing does
	// not name.
	Unlisted bool
	// Unreadable counts the records in damaged parts, and the damaged requests.
	Unreadable int
	// Stale is why the files could not be read again after the scan, or the next
	// one not at its end: Next may then name a file that is gone, and Missing may
	// lack one.
	Stale error
}

const (
	filterRef       = "ref"
	filterSubject   = "subject"
	filterOperation = "operation"
	filterDecision  = "decision"
	filterFrom      = "from"
	filterTo        = "to"
)

// QueryFilters returns the filter names ParseQuery reads, in the order its
// diagnostics name them.
func QueryFilters() []string {
	return []string{filterRef, filterSubject, filterOperation, filterDecision, filterFrom, filterTo}
}

// ParseQuery reads the security-log filters from values. It returns the name
// of the first filter, in QueryFilters order, that is repeated or invalid, or
// "" when every filter is valid.
func ParseQuery(values map[string][]string) (Query, string) {
	for _, name := range QueryFilters() {
		if len(values[name]) > 1 {
			return Query{}, name
		}
	}
	get := func(name string) string {
		if v := values[name]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	f, failed := ParseFilter(get)
	q := Query{Filter: f}
	if failed != "" {
		return q, failed
	}
	for _, field := range []struct {
		name string
		at   *time.Time
	}{{filterFrom, &q.from}, {filterTo, &q.to}} {
		if text := get(field.name); text != "" {
			parsed, err := time.Parse(time.RFC3339Nano, text)
			if err != nil || parsed.IsZero() {
				return q, field.name
			}
			*field.at = parsed
		}
	}
	if !q.from.IsZero() && !q.to.IsZero() && q.to.Before(q.from) {
		return q, filterTo
	}
	return q, ""
}

func (q Query) matches(view RequestView) bool {
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	return q.Match(view.RequestID, text(view.Subject), text(view.Operation), view.Decision) &&
		(q.from.IsZero() || !view.Time.Before(q.from)) &&
		(q.to.IsZero() || view.Time.Before(q.to))
}
