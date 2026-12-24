// The Admin API's limits view: each built-in bound with its current use,
// read from the component that owns it.

package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// The limits answer's keys.
const (
	policyBytes           = "policy_bytes"
	temporaryRules        = "temporary_rules"
	blockedAccounts       = "blocked_accounts"
	blockedAddresses      = "blocked_addresses"
	liveViews             = "live_views"
	administratorSessions = "administrator_sessions"
	auditFiles            = "audit_files"
	auditActiveBytes      = "audit_active_bytes"
	auditArchiveBytes     = "audit_archive_bytes"
	rateCounters          = "rate_counters"
	recentRequests        = "recent_requests"
)

// limitKeys is the limits answer's keys in the answer's order.
func limitKeys() []string {
	return []string{policyBytes, temporaryRules, blockedAccounts, blockedAddresses, liveViews,
		administratorSessions, auditFiles, auditActiveBytes, auditArchiveBytes, rateCounters, recentRequests}
}

// handleLimits reports each built-in limit with its current use, so an
// administrator can see one coming before it is reached. Every figure is read
// from the component that owns it; nothing here changes a limit. The list is
// fixed: one member per built-in bound an administrator can run into.
func (s *Server) handleLimits(w http.ResponseWriter, r *http.Request, who caller) {
	active, blocked, addresses := 0, 0, 0
	if g := s.control.Current(); g != nil {
		active = len(g.Overrides())
	}
	if list := s.control.Blocked(); list != nil {
		blocked = list.Len()
	}
	if list := s.control.Addresses(); list != nil {
		addresses = list.Len()
	}
	auditBytes, auditBytesLimit, files, auditFilesLimit := s.audit.Usage()
	archive, _ := s.audit.Archive()
	document, err := s.confirmedBytes(r.Context())
	if err != nil {
		s.fail(w, r, &who, "unavailable", monitor.FailStore, err)
		return
	}
	limit := func(used, max int64) map[string]int64 { return map[string]int64{"used": used, "max": max} }
	pipeline.WriteJSON(w, http.StatusOK, map[string]any{
		policyBytes:           limit(document, int64(s.config.Limits.PolicyBytes)),
		temporaryRules:        limit(int64(active), store.MaxActiveOverrides),
		blockedAccounts:       limit(int64(blocked), store.MaxBlockedAccounts),
		blockedAddresses:      limit(int64(addresses), store.MaxBlockedAddresses),
		liveViews:             limit(int64(s.observations.Viewers()), monitor.MaxStreams),
		administratorSessions: limit(int64(s.sessions.Count(time.Now())), session.Max),
		auditFiles:            limit(files, auditFilesLimit),
		auditActiveBytes:      limit(auditBytes, auditBytesLimit),
		auditArchiveBytes:     limit(archive.Bytes, archive.Budget),
		rateCounters:          limit(int64(s.limiter.Size()), int64(s.limiter.Capacity())),
		recentRequests:        limit(int64(s.observations.Retained()), int64(s.observations.Window())),
	})
}

// revisionSize is the stored size of one revision's document; revisions
// never change, so it is read once per confirmed revision.
type revisionSize struct{ id, bytes int64 }

// confirmedBytes is the stored size of the confirmed policy document; 0 when
// no policy is confirmed.
func (s *Server) confirmedBytes(ctx context.Context) (int64, error) {
	a, err := s.store.Load(ctx)
	// A quarantine after a restore keeps the confirmed document, so only
	// a deployment that never confirmed one reports 0.
	if err != nil || a.Confirmed == 0 {
		return 0, err
	}
	if known := s.confirmedSize.Load(); known != nil && known.id == a.Confirmed {
		return known.bytes, nil
	}
	revision, found, err := s.store.Revision(ctx, a.Confirmed)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("confirmed revision %d is not stored", a.Confirmed)
	}
	size := int64(len(revision.Document))
	s.confirmedSize.Store(&revisionSize{a.Confirmed, size})
	return size, nil
}
