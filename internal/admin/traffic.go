// Admin API traffic summary.

package admin

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

const (
	windowMinute = 60
	windowFive   = 300
	windowHour   = 3600
	// bars is the chart's interval count.
	bars = 60
)

// windows is the spans a traffic answer accepts.
func windows() []int {
	return []int{windowMinute, windowFive, windowHour}
}

// reason counts the refusals of one code. Module is the extension module that
// chose the code, and is empty for the gateway's own refusals.
type reason struct {
	Code   string `json:"code"`
	Module string `json:"module,omitempty"`
	Count  int    `json:"count"`
}

type second struct {
	At      time.Time `json:"at"`
	Allowed int       `json:"allowed"`
	Refused int       `json:"refused"`
}

type refusedBy struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Refused    int    `json:"refused"`
	LatestCode string `json:"latest_code"`
	Module     string `json:"module,omitempty"`
	// at is the time of the refusal that LatestCode names.
	at time.Time
}

type totals struct {
	Total   int `json:"total"`
	Allowed int `json:"allowed"`
	Refused int `json:"refused"`
}

type interval struct {
	At        time.Time `json:"at"`
	Count     int       `json:"count"`
	P50       float64   `json:"p50_ms"`
	P95       float64   `json:"p95_ms"`
	durations []float64
}

// summary is the traffic answer's body.
type summary struct {
	Window      int                    `json:"window_seconds"`
	Total       int                    `json:"total"`
	Allowed     int                    `json:"allowed"`
	Refused     int                    `json:"refused"`
	ByAPI       []monitor.TrafficGroup `json:"by_api"`
	Reasons     []reason               `json:"refusal_reasons"`
	Seconds     []second               `json:"per_second"`
	ByOperation []monitor.TrafficGroup `json:"by_operation"`
	TopRefused  []refusedBy            `json:"top_refused"`
	Previous    *totals                `json:"previous"`
	Latency     []interval             `json:"latency"`
	CoversFrom  time.Time              `json:"covers_from"`
	Complete    bool                   `json:"complete"`
}

// traffic summarizes the requests of the last window seconds; the window
// before them is compared only while the ring still holds all of it.
func (s *Server) traffic(window int) summary {
	now := time.Now().UTC()
	span := time.Duration(window) * time.Second
	start := now.Add(-span)
	previousStart := start.Add(-span)
	// Latency intervals match the chart's: window/60 seconds, on whole
	// multiples of their length on the clock.
	step := int64(window / bars)
	apis := map[string]*monitor.TrafficGroup{}
	operations := map[string]*monitor.TrafficGroup{}
	refusers := map[string]*refusedBy{}
	reasons := map[reason]int{}
	seconds := map[int64]second{}
	intervals := map[int64]interval{}
	current, previous := totals{}, totals{}
	// The ring is newest first, but a request can enter it after a later one,
	// so the latest refusal of each account or address is found by its time.
	// The walk ends soon after previousStart.
	s.observations.Walk(previousStart, func(event *monitor.Entry) bool {
		if event.Time.Before(previousStart) || event.Time.After(now) {
			return true
		}
		allowed := event.Allowed()
		if event.Time.Before(start) {
			previous.Total++
			if allowed {
				previous.Allowed++
			} else {
				previous.Refused++
			}
			return true
		}
		current.Total++
		api := cmp.Or(event.API, policy.Unrouted)
		if apis[api] == nil {
			apis[api] = &monitor.TrafficGroup{API: api}
		}
		apis[api].Add(event)
		if event.Operation != "" {
			if operations[event.Operation] == nil {
				operations[event.Operation] = &monitor.TrafficGroup{API: api, Operation: event.Operation}
			}
			operations[event.Operation].Add(event)
		}
		at := event.Time.Unix()
		sec, found := seconds[at]
		if !found {
			sec = second{At: time.Unix(at, 0).UTC()}
		}
		bucket := at - at%step
		slot, found := intervals[bucket]
		if !found {
			slot = interval{At: time.Unix(bucket, 0).UTC()}
		}
		slot.Count++
		slot.durations = append(slot.durations, event.DurationMS)
		intervals[bucket] = slot
		if allowed {
			current.Allowed++
			sec.Allowed++
			seconds[at] = sec
			return true
		}
		current.Refused++
		sec.Refused++
		seconds[at] = sec
		if code := event.Answered(); code != "" {
			reasons[reason{Code: code, Module: event.Refuser()}]++
		}
		kind, id := "address", event.ClientAddress
		if event.Subject != "" {
			kind, id = "account", event.Subject
		}
		key := kind + " " + id
		if refusers[key] == nil {
			refusers[key] = &refusedBy{Kind: kind, ID: id}
		}
		entry := refusers[key]
		if event.Time.After(entry.at) {
			entry.at = event.Time
			entry.LatestCode = event.Answered()
			entry.Module = event.Refuser()
		}
		entry.Refused++
		return true
	})
	byAPI := []monitor.TrafficGroup{}
	for _, group := range apis {
		byAPI = append(byAPI, group.Settle())
	}
	slices.SortFunc(byAPI, func(a, b monitor.TrafficGroup) int { return strings.Compare(a.API, b.API) })
	byOperation := []monitor.TrafficGroup{}
	for _, group := range operations {
		byOperation = append(byOperation, group.Settle())
	}
	byOperation = monitor.TrafficTop(byOperation, func(g monitor.TrafficGroup) int { return g.Total }, func(g monitor.TrafficGroup) string { return g.Operation }, monitor.TopLimit)
	topRefused := []refusedBy{}
	for _, entry := range refusers {
		topRefused = append(topRefused, *entry)
	}
	topRefused = monitor.TrafficTop(topRefused, func(e refusedBy) int { return e.Refused }, func(e refusedBy) string { return e.Kind + " " + e.ID }, monitor.TopLimit)
	refusalReasons := []reason{}
	for _, entry := range slices.SortedFunc(maps.Keys(reasons), func(a, b reason) int {
		return cmp.Or(strings.Compare(a.Code, b.Code), strings.Compare(a.Module, b.Module))
	}) {
		entry.Count = reasons[entry]
		refusalReasons = append(refusalReasons, entry)
	}
	perSecond := []second{}
	for _, at := range slices.Sorted(maps.Keys(seconds)) {
		perSecond = append(perSecond, seconds[at])
	}
	latency := []interval{}
	for _, at := range slices.Sorted(maps.Keys(intervals)) {
		entry := intervals[at]
		entry.P50, entry.P95 = monitor.Percentiles(entry.durations)
		latency = append(latency, entry)
	}
	// A comparison needs the whole previous window: when this process started
	// after previousStart, or the ring dropped requests from inside it, none is
	// given. The current window says from when it is complete (never before
	// this process started recording) so a chart shows earlier seconds as unknown.
	started := s.observations.Started()
	latest, dropped := s.observations.CompleteAfter()
	var earlier *totals
	if !started.After(previousStart) && (!dropped || latest.Before(previousStart)) {
		earlier = &previous
	}
	covers, complete := start, !started.After(start) && (!dropped || latest.Before(start))
	if !complete {
		covers = started
		if dropped {
			// CompleteAfter is exclusive (requests strictly after latest); advance to
			// the next whole millisecond so millisecond-precision clients never treat
			// a dropped boundary second as covered.
			afterDrop := latest.Truncate(time.Millisecond).Add(time.Millisecond)
			if afterDrop.After(covers) {
				covers = afterDrop
			}
		}
		covers = covers.UTC()
	}
	return summary{
		Window: window, Total: current.Total, Allowed: current.Allowed, Refused: current.Refused,
		ByAPI: byAPI, Reasons: refusalReasons, Seconds: perSecond, ByOperation: byOperation,
		TopRefused: topRefused, Previous: earlier, Latency: latency, CoversFrom: covers, Complete: complete,
	}
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request, who caller) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		adminError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	window := windowMinute
	if text := query.Get("window"); text != "" {
		window, err = strconv.Atoi(text)
		if strconv.Itoa(window) != text {
			err = fmt.Errorf("invalid window")
		}
	}
	// Only these spans are accepted; an answer reads the current and previous window.
	if err != nil || !knownQuery(query, "window") || !slices.Contains(windows(), window) {
		adminError(w, http.StatusBadRequest, "bad_request", "")
		return
	}
	WriteJSON(w, http.StatusOK, s.traffic(window))
}
