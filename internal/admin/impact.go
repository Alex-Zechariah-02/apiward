// Admin API impact estimate for a candidate.

package admin

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// candidateGeneration compiles a stored draft with the active overrides,
// as an activation would, beside the generation in force. It settles no
// deadline and publishes nothing. On failure it has answered the request.
func (s *Server) candidateGeneration(w http.ResponseWriter, r *http.Request, who caller, id int64) (current, candidate *compile.Generation, ok bool) {
	stored, found, err := s.store.Candidate(r.Context(), id)
	if err != nil {
		s.fail(w, r, &who, "gateway_unavailable", monitor.FailStore, err)
		return nil, nil, false
	}
	if !found {
		adminError(w, http.StatusNotFound, "not_found", "")
		return nil, nil, false
	}
	policy, err := policy.DecodePolicyWith(stored.Document, s.config.Limits, s.modules)
	if err != nil {
		adminError(w, http.StatusUnprocessableEntity, "candidate_invalid", "")
		return nil, nil, false
	}
	// Both use the same complete-policy resolver as an activation, including
	// independent temporary controls.
	current, authority, err := s.control.Capture(r.Context())
	if err != nil {
		s.fail(w, r, &who, "gateway_unavailable", monitor.FailStore, err)
		return nil, nil, false
	}
	if current == nil {
		adminError(w, http.StatusServiceUnavailable, "gateway_unavailable", "")
		return nil, nil, false
	}
	candidate, err = controller.CandidateGenerationWith(s.control.Network(), policy, stored.Parent, authority.Overrides, s.config.Limits, s.modules)
	if err != nil {
		adminError(w, http.StatusUnprocessableEntity, "candidate_invalid", "")
		return nil, nil, false
	}
	return current, candidate, true
}

// The gaps an impact preview names in not_previewed.
const (
	gapRate     = "rate"
	gapBody     = "body"
	gapIdentity = "unobserved_identity"
	gapRequest  = "unrecorded_request"
)

// unpreviewed is every gap name, in the order the answer reports them.
func unpreviewed() []string {
	return []string{gapRate, gapBody, gapIdentity, gapRequest}
}

// preview waits for the one place of a preview: each copies the whole window and
// compiles a policy. free gives the place up. It waits, where a log scan answers
// busy at once, since a preview takes milliseconds. ok is false once the client left.
func (s *Server) preview(r *http.Request) (free func(), ok bool) {
	select {
	case s.previews <- struct{}{}:
		return sync.OnceFunc(func() { <-s.previews }), true
	case <-r.Context().Done():
		return nil, false
	}
}

func (s *Server) handleImpact(w http.ResponseWriter, r *http.Request, who caller) {
	if !noRequestBody(w, r) {
		return
	}
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	free, ok := s.preview(r)
	if !ok {
		return
	}
	defer free()
	before, after, ok := s.candidateGeneration(w, r, who, id)
	if !ok {
		return
	}
	type flip struct {
		Operation string   `json:"operation"`
		Subject   *string  `json:"subject"`
		Roles     []string `json:"roles"`
		Before    string   `json:"before"`
		After     string   `json:"after"`
		AfterCode *string  `json:"after_code"`
		Count     int      `json:"count"`
	}
	events := s.observations.Snapshot()
	groups := map[string]flip{}
	unidentified, unrecorded := 0, 0
	for _, event := range events {
		old, _, oldOperation, oldGap := monitor.PreviewDecision(before, event)
		current, code, operation, currentGap := monitor.PreviewDecision(after, event)
		if oldGap == monitor.GapRequest || currentGap == monitor.GapRequest {
			unrecorded++
			continue
		}
		if oldGap == monitor.GapIdentity || currentGap == monitor.GapIdentity {
			unidentified++
			continue
		}
		if old == current {
			continue
		}
		if operation == "" {
			operation = oldOperation
		}
		value := flip{Operation: operation, Subject: event.Subject, Roles: event.ClaimedRoles(), Before: old, After: current, AfterCode: monitor.OptionalString(code)}
		key, err := json.Marshal(value)
		if err != nil {
			panic(fmt.Errorf("encoding an impact group: %w", err))
		}
		group, found := groups[string(key)]
		if !found {
			group = value
		}
		group.Count++
		groups[string(key)] = group
	}
	flips := []flip{}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		flips = append(flips, groups[key])
	}
	now := time.Now().UTC()
	from := now
	if len(events) > 0 {
		from = events[len(events)-1].Time
	}
	type window struct {
		From            time.Time `json:"from"`
		To              time.Time `json:"to"`
		Requests        int       `json:"requests"`
		Previewed       int       `json:"previewed"`
		IdentityUnknown int       `json:"identity_unknown"`
		RequestUnknown  int       `json:"request_unknown"`
	}
	notPreviewed := []string{gapRate, gapBody}
	if unidentified > 0 {
		notPreviewed = append(notPreviewed, gapIdentity)
	}
	if unrecorded > 0 {
		notPreviewed = append(notPreviewed, gapRequest)
	}
	free() // a slow reader of the answer holds up no other preview
	WriteJSON(w, http.StatusOK, struct {
		Window       window   `json:"window"`
		Flips        []flip   `json:"flips"`
		NotPreviewed []string `json:"not_previewed"`
	}{window{from, now, len(events), len(events) - unidentified - unrecorded, unidentified, unrecorded}, flips, notPreviewed})
}
