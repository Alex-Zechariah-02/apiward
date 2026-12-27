// Ingress refusals, and policy refusals beyond an address's budget, counted
// rather than recorded one by one.

package audit

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"
)

// summaryKind is the one record whose Counts are requests.
const summaryKind = "audit.ingress_summary"

// Requests refused at ingress (a target not in origin form, a tunnel, an
// upgrade, a declared body over the ceiling, overload) reach no policy, so
// they are counted and written as one audit.ingress_summary record per
// SummaryInterval, with the addresses that sent the most. A flood of them
// costs a counter, not a durable record each.
const (
	// SummaryInterval keeps a flood to one record a minute while still
	// placing it in time to the minute.
	SummaryInterval = time.Minute
	// summaryTop is how many of the busiest addresses one summary names:
	// enough to see a flood's sources, few enough for one readable record.
	summaryTop = 16
	// summaryAddresses bounds the addresses counted per interval; refusals
	// from further addresses still count in their reason.
	summaryAddresses = 4096
)

// AddressCount is how many refusals one client address had.
type AddressCount struct {
	Address string `json:"address"`
	Count   uint64 `json:"count"`
}

type ingressSummary struct {
	mu        sync.Mutex
	since     time.Time
	reasons   map[string]uint64
	addresses map[string]uint64
	// pending counts the refusals gathered here, or taken for a summary that the
	// writer has neither written nor counted as lost yet.
	pending uint64
	// refusals counts the full refusal records each address had this
	// interval (RecordRefusal).
	refusals map[string]int
}

// RefusalRecords is how many policy refusals (401, 403, 429) one client
// address may have as full records per SummaryInterval; further ones are
// counted in the summary, so one cheap request type cannot force a durable
// record each and push older evidence out of the log.
const RefusalRecords = 60

// KeySeparator joins the stage, reason and operation of a counted policy
// refusal into its key in the summary.
const KeySeparator = "/"

// RecordRefusal records a policy refusal in full while its client address
// has had fewer than refusalRecords this interval, and otherwise counts it
// in the summary under "<stage>/<reason>/<operation>", with exact counts.
// Refusals from addresses beyond the summaryAddresses tracked are counted
// too. It returns the record's time, or the time it was counted.
func (a *AuditLog) RecordRefusal(e Event) time.Time {
	if a.refusalBudget(e.ClientAddress) {
		return a.Record(e)
	}
	a.Summarise(strings.Join([]string{e.Stage, cmp.Or(e.Reason, e.Error), e.Operation}, KeySeparator), e.ClientAddress)
	return time.Now().UTC()
}

// refusalBudget takes one full refusal record from address's budget, or
// reports that it has none left.
func (a *AuditLog) refusalBudget(address string) bool {
	s := &a.summary
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refusals == nil {
		s.refusals = map[string]int{}
	}
	n, known := s.refusals[address]
	if n >= RefusalRecords || (!known && len(s.refusals) >= summaryAddresses) {
		return false
	}
	s.refusals[address] = n + 1
	return true
}

// Summarise counts one refusal under reason in the next summary. Like a record,
// it needs a producer that has not returned.
func (a *AuditLog) Summarise(reason, address string) {
	if !a.producers.submit() {
		a.refused.add(summaryKind, 1)
		return
	}
	defer a.producers.release()
	s := &a.summary
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reasons == nil {
		s.since = time.Now().UTC()
		s.reasons, s.addresses = map[string]uint64{}, map[string]uint64{}
	}
	s.reasons[reason]++
	s.pending++
	if _, known := s.addresses[address]; known || len(s.addresses) < summaryAddresses {
		s.addresses[address]++
	}
}

// settle takes count refusals off the pending ones: their summary is written, or
// they are in the loss count.
func (s *ingressSummary) settle(count uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending -= count
}

// waiting is the number of pending refusals.
func (s *ingressSummary) waiting() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending
}

// takeSummary returns the counted refusals as one event and starts a new
// interval, or false when none were counted.
func (a *AuditLog) takeSummary() (Event, bool) {
	s := &a.summary
	s.mu.Lock()
	reasons, addresses, since := s.reasons, s.addresses, s.since
	s.reasons, s.addresses, s.refusals = nil, nil, nil
	s.mu.Unlock()
	if reasons == nil {
		return Event{}, false
	}
	top := make([]AddressCount, 0, len(addresses))
	for address, count := range addresses {
		top = append(top, AddressCount{Address: address, Count: count})
	}
	slices.SortFunc(top, func(x, y AddressCount) int {
		return cmp.Or(cmp.Compare(y.Count, x.Count), cmp.Compare(x.Address, y.Address))
	})
	return Event{Kind: summaryKind, First: since, Counts: reasons, Addresses: top[:min(len(top), summaryTop)]}, true
}
