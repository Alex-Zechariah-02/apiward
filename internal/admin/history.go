// Admin API change history reads and filters.

package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// handleHistory lists recorded transitions, oldest first unless order=desc,
// optionally only those of the comma-separated kinds, the outcome or the
// actor given. Filters apply before the page limit, and the cursor is the
// last entry's seq in the chosen order.
func (s *Server) handleHistory(w http.ResponseWriter, r *http.Request, who caller) {
	after, limit, query, ok := page(w, r, "order", "kind", "outcome", "actor")
	if !ok {
		return
	}
	cursor, ok := numericCursor(w, after)
	if !ok {
		return
	}
	filter, ok := historyFilterOf(query)
	if !ok {
		adminError(w, http.StatusBadRequest, "bad_request", "page")
		return
	}
	rows, err := s.store.History(r.Context(), filter, cursor, limit+1)
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	items, next := lookahead(rows, limit, func(e store.HistoryEntry) int64 { return e.Seq })
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items, Next: next})
}

// maxHistoryKinds bounds the kinds one history listing may select.
const maxHistoryKinds = 16

// historyFilterOf reads the history order and filters, which page has
// admitted as single parameters. A parameter that is present must be valid.
func historyFilterOf(query url.Values) (store.HistoryFilter, bool) {
	var filter store.HistoryFilter
	if query.Has("order") {
		switch query.Get("order") {
		case "asc":
		case "desc":
			filter.NewestFirst = true
		default:
			return filter, false
		}
	}
	if query.Has("kind") {
		filter.Kinds = strings.SplitN(query.Get("kind"), ",", maxHistoryKinds+1)
		invalid := func(kind string) bool { return !historyKind(kind) }
		if len(filter.Kinds) > maxHistoryKinds || slices.ContainsFunc(filter.Kinds, invalid) {
			return filter, false
		}
	}
	if query.Has("outcome") {
		filter.Outcome = query.Get("outcome")
		if filter.Outcome != store.OutcomeCommitted && filter.Outcome != store.OutcomeRejected {
			return filter, false
		}
	}
	if query.Has("actor") {
		filter.Actor = query.Get("actor")
		if filter.Actor == "" || len(filter.Actor) > policy.MaxIDLength || !utf8.ValidString(filter.Actor) {
			return filter, false
		}
	}
	return filter, true
}

// historyKind reports whether kind is shaped like a recorded transition
// kind, such as "cpa.confirm". An unknown but well-formed kind matches no
// entry.
func historyKind(kind string) bool {
	if kind == "" || len(kind) > policy.MaxIDLength {
		return false
	}
	for _, r := range kind {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' {
			return false
		}
	}
	return true
}

func (s *Server) handleHistoryEntry(w http.ResponseWriter, r *http.Request, who caller) {
	entry, found, err := s.store.HistoryEntry(r.Context(), r.PathValue("id"))
	switch {
	case err != nil:
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
	case !found:
		adminError(w, http.StatusNotFound, "not_found", "")
	default:
		pipeline.WriteJSON(w, http.StatusOK, entry)
	}
}
