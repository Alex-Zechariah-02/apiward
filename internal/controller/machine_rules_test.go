// The changes to temporary rules, blocked accounts and blocked addresses that
// the state machine tests make, with the answers the model expects.

package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"time"

	"pgregory.net/rapid"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func (r *rig) create(t *rapid.T) move {
	s := shapes()[rapid.IntRange(0, len(shapes())-1).Draw(t, "rule")]
	s.request.ExpiresInSeconds = rapid.SampledFrom([]int64{1, 30, 60, 60, 3600, store.MaxOverrideSeconds, 0, store.MaxOverrideSeconds + 1}).Draw(t, "seconds")
	expected := near(t, r.confirmed, "expected")
	return move{kind: store.KindCreate, target: s.target, expected: expected,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			return answered(c.CreateOverride(ctx, record, s.request))
		},
		want: func(key string) verdict {
			seconds := s.request.ExpiresInSeconds
			switch {
			case r.trial != nil:
				return refuse(http.StatusConflict, reasonProvisionalActive)
			case expected != r.confirmed:
				return refuse(http.StatusPreconditionFailed, reasonPrecondition)
			case seconds < 1 || seconds > 24*60*60:
				return refuse(http.StatusBadRequest, "INVALID_EXPIRY")
			}
			for _, held := range r.governing() {
				if held.target == s.target {
					return verdict{status: http.StatusConflict, reason: reasonOverrideConflict, holder: held.id}
				}
			}
			if s.fits(r.version(r.confirmed).variant) != "" {
				return refuse(http.StatusBadRequest, policy.CodeInvalidValue)
			}
			made := &rule{shape: s, id: int64(len(r.rules) + 1), base: r.confirmed, expires: r.now().Add(time.Duration(seconds) * time.Second), status: store.OverrideActive}
			return verdict{status: http.StatusOK, version: r.confirmed,
				body:  string(mustJSON(Outcome{Transition: key, Outcome: store.OutcomeCommitted, Revision: r.confirmed, Override: made.id, Target: s.target, Expires: made.expires})),
				apply: func() { r.rules = append(r.rules, made) }}
		}}
}

func (r *rig) revoke(t *rapid.T) move {
	id := near(t, int64(len(r.rules)), "rule")
	if active := r.governing(); len(active) > 0 && rapid.Bool().Draw(t, "active") {
		id = active[0].id
	}
	return move{kind: store.KindRevoke, target: store.Target(store.TargetOverride, id), withdraws: true,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			return answered(c.RevokeOverride(ctx, record, id))
		},
		want: func(key string) verdict {
			if id < 1 || id > int64(len(r.rules)) {
				return refuse(http.StatusNotFound, reasonNotFound)
			}
			ended := r.rules[id-1]
			if ended.status != store.OverrideActive {
				return verdict{status: http.StatusConflict, reason: reasonAlreadyResolved, pruned: reasonNotFound}
			}
			return verdict{status: http.StatusOK, version: r.active(),
				body:  string(mustJSON(Outcome{Transition: key, Outcome: store.OutcomeCommitted, Revision: r.active(), Override: id, Target: ended.target, Expires: ended.expires, Disposition: store.OverrideRevoked})),
				apply: func() { ended.status = store.OverrideRevoked }}
		}}
}

func subjects() []string { return []string{"cust-1", "cust-2", "cust-3"} }

func ranges() []string { return []string{"198.51.100.0/24", "198.51.100.7/32", "2001:db8::/32"} }

// match draws the entity tag an unblock names: none, the entry's, or an old one.
func match[T store.BlockedAccount | store.BlockedAddress](t *rapid.T, entry T) *string {
	switch rapid.IntRange(0, 2).Draw(t, "match") {
	case 1:
		tag, err := store.BlockTag(entry)
		if err != nil {
			t.Fatal(err)
		}
		return &tag
	case 2:
		return new("\"old\"")
	}
	return nil
}

func (r *rig) block(t *rapid.T) move {
	subject, reason := rapid.SampledFrom(subjects()).Draw(t, "subject"), rapid.SampledFrom([]string{"fraud", "abuse"}).Draw(t, "reason")
	return move{kind: store.KindAccountBlock, target: subject,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			body, status := c.Block(ctx, record, reason)
			return string(body), status
		},
		want: func(string) verdict {
			entry, found := r.accounts[subject]
			if !found || entry.Reason != reason {
				entry = store.BlockedAccount{Subject: subject, Reason: reason, BlockedBy: "root", BlockedAt: r.now()}
			}
			return verdict{status: http.StatusOK, body: string(mustJSON(entry)), apply: func() { r.accounts[subject] = entry }}
		}}
}

func (r *rig) unblock(t *rapid.T) move {
	subject := rapid.SampledFrom(subjects()).Draw(t, "subject")
	tag := match(t, r.accounts[subject])
	return move{kind: store.KindAccountUnblock, target: subject,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			body, status := c.Unblock(ctx, record, tag)
			return string(body), status
		},
		want: func(string) verdict {
			entry, found := r.accounts[subject]
			return lifted(entry, found, tag, "subject", subject, func() { delete(r.accounts, subject) })
		}}
}

// lifted is the answer to an unblock of entry.
func lifted[T store.BlockedAccount | store.BlockedAddress](entry T, found bool, tag *string, name, key string, apply func()) verdict {
	if !found {
		return refuse(http.StatusNotFound, reasonNotFound)
	}
	if current, err := store.BlockTag(entry); tag != nil && (err != nil || *tag != current) {
		return refuse(http.StatusPreconditionFailed, reasonPrecondition)
	}
	return verdict{status: http.StatusOK, body: string(mustJSON(map[string]any{name: key, "unblocked": true})), apply: apply}
}

func (r *rig) blockAddress(t *rapid.T) move {
	prefix := netip.MustParsePrefix(rapid.SampledFrom(ranges()).Draw(t, "range"))
	entry := store.BlockedAddress{Range: prefix.String(), Prefix: prefix, Reason: rapid.SampledFrom([]string{"scan", "abuse"}).Draw(t, "reason")}
	const month = 30 * 24 * time.Hour
	if ahead := rapid.SampledFrom([]time.Duration{0, time.Minute, time.Minute, time.Hour, month, time.Minute - time.Millisecond, month + time.Millisecond}).Draw(t, "expiry"); ahead > 0 {
		entry.ExpiresAt = new(r.now().Add(ahead))
	}
	return move{kind: store.KindAddressBlock, target: entry.Range,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			body, status := c.BlockAddress(ctx, record, entry)
			return string(body), status
		},
		want: func(string) verdict {
			made := entry
			made.BlockedBy, made.BlockedAt = "root", r.now()
			if made.ExpiresAt != nil {
				if ahead := made.ExpiresAt.Sub(r.now()); ahead < time.Minute || ahead > month {
					return verdict{status: http.StatusBadRequest, reason: "BAD_REQUEST", unstored: true}
				}
			}
			if held, found := r.blocked(made.Range); found && held.Reason == made.Reason && string(mustJSON(held.ExpiresAt)) == string(mustJSON(made.ExpiresAt)) {
				made = held
			}
			return verdict{status: http.StatusOK, body: string(mustJSON(made)), apply: func() { r.addresses[made.Range] = made }}
		}}
}

func (r *rig) unblockAddress(t *rapid.T) move {
	prefix := netip.MustParsePrefix(rapid.SampledFrom(ranges()).Draw(t, "range"))
	key := prefix.String()
	tag := match(t, r.addresses[key])
	return move{kind: store.KindAddressUnblock, target: key,
		run: func(ctx context.Context, c *Controller, record store.TransitionRecord) (string, int) {
			body, status := c.UnblockAddress(ctx, record, store.BlockedAddress{Range: key, Prefix: prefix}, tag)
			return string(body), status
		},
		want: func(string) verdict {
			entry, found := r.blocked(key)
			return lifted(entry, found, tag, "range", key, func() { delete(r.addresses, key) })
		}}
}

// differing names the blocked entry that the gateway and the model hold
// differently.
func (r *rig) differing() string {
	accounts, index := r.c.Blocked(), r.c.AddressIndex()
	if accounts == nil || index == nil {
		return "no list"
	}
	for _, subject := range subjects() {
		got, found := accounts.Find(subject)
		want, blocked := r.accounts[subject]
		if found != blocked || string(mustJSON(got)) != string(mustJSON(want)) {
			return subject
		}
	}
	for _, text := range []string{"198.51.100.7", "198.51.100.8", "2001:db8::1", "203.0.113.1"} {
		addr, blocked := netip.MustParseAddr(text), false
		for key, entry := range r.addresses {
			_, active := r.blocked(key)
			blocked = blocked || active && entry.Prefix.Contains(addr)
		}
		if index.Blocks(addr, r.c.Clock().Now()) != blocked {
			return text
		}
	}
	return ""
}

// reasonOf reads the reason and the outcome of an answer in either form.
func reasonOf(body string) (reason, outcome string, holder int64) {
	var read struct {
		Reason, Outcome, Error string
		Override               int64
	}
	if err := json.Unmarshal([]byte(body), &read); err != nil {
		return "not JSON: " + body, "", 0
	}
	if read.Outcome == "" || read.Error != "" {
		// A blocked entry has a reason of its own.
		read.Reason = read.Error
	}
	return read.Reason, read.Outcome, read.Override
}
