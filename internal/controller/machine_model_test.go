// The model of the state machine tests: which policy, temporary rules and
// blocks a deployment has, by the contract and docs/policy.md, and nothing on
// how the controller stores or publishes them.

package controller

import (
	"fmt"
	"slices"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// keep is how many policy versions the deployment keeps.
const keep = 2

// The two rate counts a policy of the model gives read-b, and the counts the
// temporary rules raise them to and lower them to.
const (
	lowRate, highRate = 10, 20
	raised, lowered   = 50, 5
)

// variant is a policy: what WRITER may do with read-b, and read-b's rate.
type variant struct {
	granted bool
	rate    int64
}

func (v variant) policy() policy.Policy {
	p := storetest.Protected()
	for i := range p.Operations {
		if p.Operations[i].ID == "read-b" {
			p.Operations[i].Rate = storetest.Rate(v.rate, 60)
		}
	}
	if v.granted {
		p.Permits = append(p.Permits, policy.Permit{Role: "WRITER", Operation: "read-b"})
	}
	return p
}

type version struct {
	variant
	at time.Time
}

type draft struct {
	variant
	parent int64
	status string
}

// trial is a policy version that waits for its confirmation.
type trial struct {
	version, draft int64
	deadline       time.Time
}

// shape is one temporary rule an administrator can ask for.
type shape struct {
	request OverrideRequest
	target  string
	// fits reports the refused field for a policy; "" when the rule fits.
	fits func(variant) string
	// moved reports whether a change between two policies touches the rule.
	moved func(before, after variant) bool
}

func shapes() []shape {
	never := func(variant, variant) bool { return false }
	granted := func(a, b variant) bool { return a.granted != b.granted }
	rated := func(a, b variant) bool { return a.rate != b.rate }
	when := func(field string, fits func(variant) bool) func(variant) string {
		return func(v variant) string {
			if fits(v) {
				return ""
			}
			return field
		}
	}
	always := func(variant) string { return "" }
	return []shape{
		{permitOverride(store.OverrideException, "READER", "write-a", 0), "permit:READER:write-a", always, never},
		{permitOverride(store.OverrideException, "WRITER", "read-b", 0), "permit:WRITER:read-b", when("role", func(v variant) bool { return !v.granted }), granted},
		{permitOverride(store.OverrideContainment, "WRITER", "read-b", 0), "permit:WRITER:read-b", when("role", func(v variant) bool { return v.granted }), granted},
		{rateOverride(store.OverrideException, "read-b", raised, 0), "rate:read-b", always, rated},
		{rateOverride(store.OverrideContainment, "read-b", lowered, 0), "rate:read-b", always, rated},
		{rateOverride(store.OverrideException, "read-b", lowered, 0), "rate:read-b", func(variant) string { return "count" }, never},
		{operationContainment("read-a", 0), "operation:read-a", always, never},
		{permitOverride(store.OverrideException, "READER", "denied", 0), "permit:READER:denied", func(variant) string { return "operation" }, never},
	}
}

// rule is a temporary rule; status is active until it ends.
type rule struct {
	shape
	id, base int64
	expires  time.Time
	status   string
	// turn is the number of changes sent when the rule expired.
	turn int
}

type model struct {
	versions  []version // version n is at n-1
	drafts    []draft   // draft n is at n-1
	rules     []*rule   // rule n is at n-1
	confirmed int64
	trial     *trial
	ended     map[int64]string // how each trial ended
	accounts  map[string]store.BlockedAccount
	addresses map[string]store.BlockedAddress
	turn      int // the changes sent so far, repeats of a kept answer aside
	// trusted is when a clock set back is past the recorded time again.
	trusted time.Time
	// ahead is how far the gateway's clock is before the bubble's.
	ahead time.Duration
}

func newModel() *model {
	return &model{
		versions: []version{{variant{rate: lowRate}, time.Now()}}, confirmed: 1,
		ended: map[int64]string{}, accounts: map[string]store.BlockedAccount{}, addresses: map[string]store.BlockedAddress{},
	}
}

func (m *model) now() time.Time { return time.Now().Add(m.ahead).UTC() }

// active is the version in force.
func (m *model) active() int64 {
	if m.trial != nil {
		return m.trial.version
	}
	return m.confirmed
}

func (m *model) version(id int64) version { return m.versions[id-1] }

// oldest is the oldest version that history keeps for its own sake.
func (m *model) oldest() int64 { return max(1, int64(len(m.versions)-keep+1)) }

// governing lists the temporary rules in force, oldest first.
func (m *model) governing() []*rule {
	var active []*rule
	for _, r := range m.rules {
		if r.status == store.OverrideActive {
			active = append(active, r)
		}
	}
	return active
}

// settle ends what is over now. Time alone decides it, whether or not the
// gateway ran, or could write.
func (m *model) settle() {
	now := m.now()
	for _, r := range m.governing() {
		if !now.Before(r.expires) {
			r.status, r.turn = store.OverrideExpired, m.turn
		}
	}
	if m.trial != nil && !now.Before(m.trial.deadline) {
		m.ended[m.trial.version], m.trial = store.DispositionTimedOut, nil
	}
}

// blocked is the entry of a range that is blocked now.
func (m *model) blocked(key string) (store.BlockedAddress, bool) {
	entry, found := m.addresses[key]
	if !found || entry.ExpiresAt != nil && !m.now().Before(*entry.ExpiresAt) {
		return store.BlockedAddress{}, false
	}
	return entry, true
}

// sign names the version and the rules in force.
func (m *model) sign() string {
	sign := fmt.Sprint(m.active())
	for _, r := range m.governing() {
		sign += fmt.Sprintf("+%d", r.id)
	}
	return sign
}

// until is when the policy in force must be decided again; zero for never.
func (m *model) until() time.Time {
	var first time.Time
	if m.trial != nil {
		first = m.trial.deadline
	}
	for _, r := range m.governing() {
		if first.IsZero() || r.expires.Before(first) {
			first = r.expires
		}
	}
	return first
}

// ask is one request the model and the generation must decide alike.
type ask struct{ role, operation, method, path string }

func asks() []ask {
	var all []ask
	for _, role := range []string{"READER", "WRITER"} {
		all = append(all, ask{role, "read-a", "GET", "/a/x"}, ask{role, "write-a", "POST", "/a/item"},
			ask{role, "read-b", "GET", "/b/x"}, ask{role, "denied", "GET", "/d"})
	}
	return all
}

// allows decides a request by the policy in force and the rules on top of it.
func (m *model) allows(q ask) bool {
	granted := q.operation == "read-a" ||
		q.role == "WRITER" && q.operation == "write-a" ||
		q.role == "READER" && q.operation == "read-b" ||
		q.role == "WRITER" && q.operation == "read-b" && m.version(m.active()).granted
	for _, r := range m.governing() {
		switch r.target {
		case "permit:" + q.role + ":" + q.operation:
			granted = r.request.Type == store.OverrideException
		case "operation:" + q.operation:
			return false
		}
	}
	return granted
}

// rate is read-b's request count.
func (m *model) rate() int64 {
	for _, r := range m.governing() {
		if r.target == "rate:read-b" {
			return *r.request.Count
		}
	}
	return m.version(m.active()).rate
}

// differs names the first way in which g does not enforce the model.
func (m *model) differs(g *compile.Generation) string {
	var ids []int64
	for _, r := range m.governing() {
		ids = append(ids, r.id)
	}
	switch {
	case g.Revision() != m.active():
		return "version"
	case !slices.Equal(g.Overrides(), ids):
		return "temporary rules"
	case !g.NotAfter().Equal(m.until()):
		return "deadline"
	}
	for _, q := range asks() {
		question, field := compile.NewQuestion(q.method, q.path, "", nil, []string{q.role})
		if field != "" {
			return "question " + field
		}
		if g.Decide(question, func() bool { return false }).Allowed != m.allows(q) {
			return q.role + " " + q.operation
		}
	}
	for _, r := range g.Rules() {
		if r.Operation() == "read-b" && r.Rate().Count() != m.rate() {
			return "rate"
		}
	}
	return ""
}
