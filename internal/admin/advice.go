// Admin API advice and alerts: the fixed checks applied to the current
// generation, observed traffic and the security log.

package admin

import (
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// handleAdvice answers the configuration warnings and unused permissions for
// the generation in force, or for a stored draft compiled with the active
// overrides.
func (s *Server) handleAdvice(w http.ResponseWriter, r *http.Request, who caller) {
	g := s.control.Current()
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !knownQuery(query, "candidate") {
		adminError(w, http.StatusBadRequest, "bad_request", "query")
		return
	}
	var candidate *int64
	if query.Has("candidate") {
		text := query.Get("candidate")
		id, err := strconv.ParseInt(text, 10, 64)
		if err != nil || id < 1 || strconv.FormatInt(id, 10) != text {
			adminError(w, http.StatusBadRequest, "bad_request", "candidate")
			return
		}
		var ok bool
		if _, g, ok = s.candidateGeneration(w, r, who, id); !ok {
			return
		}
		candidate = &id
	} else if g == nil || g.Lapsed(s.control.Clock()) {
		adminError(w, http.StatusServiceUnavailable, "gateway_unavailable", "")
		return
	}
	now := time.Now()
	unused := monitor.UnusedPermissions(g, s.observations.PermitUseSnapshot(now), now)
	warnings := monitor.ConfigurationWarnings(g, s.serving == ServesPlain)
	if s.serving == HostServes {
		warnings = append(warnings, monitor.HostTransport())
		monitor.SortFindings(warnings)
	}
	pipeline.WriteJSON(w, http.StatusOK, map[string]any{
		"rules":          monitor.AdviceRules,
		"generation":     g.ID(),
		"candidate":      candidate,
		"warnings":       warnings,
		"unused_permits": unused,
	})
}

// Alert IDs raised by this package; A1 is monitor.AlertRefusals.
const (
	alertLog         = "A2"
	alertStorage     = "A3"
	alertCounters    = "A4"
	alertCertificate = "A5"
)

// alerts is every alert ID the alerts answer may carry.
func alerts() []string {
	return []string{monitor.AlertRefusals, alertLog, alertStorage, alertCounters, alertCertificate}
}

// handleAlerts evaluates the alert rules when read; nothing is evaluated per
// request.
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request, who caller) {
	now := time.Now()
	items := []monitor.Finding{}
	if spike := monitor.RefusalSpike(s.observations, now); spike != nil {
		items = append(items, *spike)
	}
	if s.audit.Failed() {
		items = append(items, monitor.Finding{ID: alertLog, Severity: monitor.SeverityCritical, Object: "security_log", Message: "The security log cannot be written, so the gateway refuses requests it cannot record."})
	}
	used, budget := s.audit.Budget()
	rate, err := s.writeRate(now)
	if err != nil {
		s.logger.Error("reading the security log's write rate", "error", err)
		s.observations.AdminFailed(monitor.FailLog)
	}
	if alert := logFilling(used, budget, rate, s.audit.Evicts()); alert != nil {
		if err != nil {
			alert.Message += " The current write rate could not be read."
		}
		items = append(items, *alert)
	}
	items = append(items, storageAlerts(s.audit.Archive())...)
	items = append(items, s.certAlerts(now)...)
	if float64(s.limiter.Size()) >= monitor.NearlyFull*float64(s.limiter.Capacity()) {
		items = append(items, monitor.Finding{ID: alertCounters, Severity: monitor.SeverityMedium, Object: "rate_counters", Message: "Rate limit counters are nearly full. When they run out, requests that need a new counter are refused."})
	}
	monitor.SortFindings(items)
	pipeline.WriteJSON(w, http.StatusOK, map[string]any{"rules": monitor.AdviceRules, "evaluated_at": now.UTC(), "alerts": items})
}

// writeRate is the active audit file's recent write rate in bytes per second,
// read over its last RateMinBytes; 0 when unknown, with the error when the
// file could not be read. A log that evicts never fills, so its file is not
// read.
func (s *Server) writeRate(now time.Time) (float64, error) {
	active, _, _, _ := s.audit.Usage()
	if s.audit.Evicts() || active < monitor.RateMinBytes {
		return 0, nil
	}
	recent, first, err := monitor.RecentRecord(s.audit.Path(), monitor.RateMinBytes)
	if err != nil {
		return 0, err
	}
	return pace(active, recent, first, now), nil
}

// pace is the bytes written since first, per second; 0 while the active file
// holds less than RateMinBytes or without a usable start.
func pace(active, bytes int64, first, now time.Time) float64 {
	elapsed := now.Sub(first).Seconds()
	if active < monitor.RateMinBytes || first.IsZero() || elapsed <= 0 {
		return 0
	}
	return float64(bytes) / elapsed
}

// logFilling is alert A3: the security log's files hold at least Filling
// (medium) or NearlyFull (critical) of its budget, files × file size, or at
// rate bytes per second (0: unknown) the rest of the budget lasts less than
// FillingTime or NearlyFullTime. A log that evicts never fills.
func logFilling(used, budget int64, rate float64, evicts bool) *monitor.Finding {
	if evicts || budget <= 0 {
		return nil
	}
	share := float64(used) / float64(budget)
	left := -1.0
	if rate > 0 {
		left = float64(max(budget-used, 0)) / rate
	}
	soon := func(limit time.Duration) bool { return left >= 0 && left < limit.Seconds() }
	var message, severity string
	switch {
	case share >= monitor.NearlyFull:
		severity = monitor.SeverityCritical
		message = "The security log is nearly full. Move earlier log files to an archive now, or the gateway will stop accepting requests when it fills."
	case soon(monitor.NearlyFullTime):
		severity = monitor.SeverityCritical
		message = "The security log will be full soon. Move earlier log files to an archive now, or the gateway will stop accepting requests when it fills."
	case share >= monitor.Filling:
		severity = monitor.SeverityMedium
		message = "The security log has used most of its space. Move earlier log files to an archive before it fills."
	case soon(monitor.FillingTime):
		severity = monitor.SeverityMedium
		message = "The security log is filling quickly. Move earlier log files to an archive before it fills."
	default:
		return nil
	}
	if left >= 0 {
		message += " At the current rate it is full in " + about(left) + "."
	}
	f := storageAlert(severity, message)
	return &f
}

const (
	minuteSeconds = 60
	twoHours      = 120
	twoDays       = 48 * 60
	dayMinutes    = 24 * 60
)

// about words a number of seconds as minutes, hours or days.
func about(seconds float64) string {
	minutes := math.Round(seconds / minuteSeconds)
	switch {
	case minutes < 1:
		return "less than a minute"
	case minutes == 1:
		return "about 1 minute"
	case minutes < twoHours:
		return fmt.Sprintf("about %.0f minutes", minutes)
	case minutes < twoDays:
		return fmt.Sprintf("about %.0f hours", math.Round(minutes/minuteSeconds))
	default:
		return fmt.Sprintf("about %.0f days", math.Round(minutes/dayMinutes))
	}
}
