// Admin API changes to the blocked address list.

package admin

import (
	"database/sql"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func (s *Server) handleBlockedAddresses(w http.ResponseWriter, r *http.Request, who caller) {
	current := s.control.Addresses()
	if current == nil {
		adminError(w, http.StatusServiceUnavailable, "gateway_unavailable", "")
		return
	}
	now := s.control.Clock().Now()
	type item struct {
		Range     string     `json:"range"`
		Reason    string     `json:"reason"`
		BlockedBy string     `json:"blocked_by"`
		BlockedAt time.Time  `json:"blocked_at"`
		ExpiresAt *time.Time `json:"expires_at"`
		ETag      string     `json:"etag"`
	}
	items := []item{}
	for _, entry := range *current {
		if !entry.Active(now) {
			continue
		}
		tag, err := store.BlockTag(entry)
		if err != nil {
			s.fail(w, r, &who, "gateway_unavailable", monitor.FailStore, err)
			return
		}
		items = append(items, item{Range: entry.Range, Reason: entry.Reason, BlockedBy: entry.BlockedBy, BlockedAt: entry.BlockedAt, ExpiresAt: entry.ExpiresAt, ETag: tag})
	}
	slices.SortFunc(items, func(a, b item) int { return strings.Compare(a.Range, b.Range) })
	pipeline.WriteJSON(w, http.StatusOK, list{Items: items})
}

// addressRange reads the {range} path value: a CIDR range in canonical form,
// IPv4-mapped IPv6 accepted as the IPv4 range it covers.
func addressRange(w http.ResponseWriter, r *http.Request) (netip.Prefix, bool) {
	prefix, ok := store.BlockRange(r.PathValue("range"))
	if !ok {
		adminError(w, http.StatusBadRequest, "bad_request", "range")
	}
	return prefix, ok
}

func (s *Server) handleBlockAddress(w http.ResponseWriter, r *http.Request, who caller) {
	prefix, ok := addressRange(w, r)
	if !ok {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	var request struct {
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
	}
	if !decodeBody(w, r, maxAdminBody, &request) {
		return
	}
	if !store.ValidBlockReason(request.Reason) {
		adminError(w, http.StatusBadRequest, "bad_request", "reason")
		return
	}
	if request.ExpiresAt != nil {
		// The controller checks the window after replay, so a retry keeps its answer.
		at := request.ExpiresAt.UTC().Truncate(time.Millisecond)
		request.ExpiresAt = &at
	}
	t, ok := s.transition(w, r, who, key, store.KindAddressBlock, prefix.String(), sql.NullInt64{}, request)
	if !ok {
		return
	}
	body, status := s.control.BlockAddress(r.Context(), t, store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: request.Reason, ExpiresAt: request.ExpiresAt})
	pipeline.WriteJSON(w, status, body)
}

func (s *Server) handleUnblockAddress(w http.ResponseWriter, r *http.Request, who caller) {
	prefix, ok := addressRange(w, r)
	if !ok || !noRequestBody(w, r) {
		return
	}
	key, ok := idempotencyKey(w, r)
	if !ok {
		return
	}
	t, match, ok := s.unblock(w, r, who, key, store.KindAddressUnblock, prefix.String())
	if !ok {
		return
	}
	body, status := s.control.UnblockAddress(r.Context(), t, store.BlockedAddress{Range: prefix.String(), Prefix: prefix}, match)
	pipeline.WriteJSON(w, status, body)
}
