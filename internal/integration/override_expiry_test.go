// Override expiry and expired overrides.

package integration

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// An override expires at its expiry time without any request or
// administrator action; the base then applies again. A revocation decided at
// or after the expiry time finds the override expired, and a revocation
// racing the expiry produces one final disposition.
func TestOverrideExpiry(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offsetFile := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offsetFile, 0)
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+offsetFile)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	baseGeneration := e.Status().Generation

	// Expiry with no traffic: only status reads while the time passes.
	kept := e.MustOverride(harness, gatewaytest.OperationContainment("read-b", 600), `"r1"`, "expiry-kept-000001")
	expiring := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 2), `"r1"`, "expiry-quiet-00001")
	gatewaytest.WaitFor(t, expiring.Expires.Add(5*time.Second), "the expiry", func() bool { return len(e.Status().Overrides) == 1 })
	s := e.Status()
	if !strings.HasPrefix(s.Generation, fmt.Sprintf("r1+o%d-", kept.Override)) {
		t.Fatalf("status after the expiry %+v", s)
	}
	e.ResetReceivers()
	if write(e, "bob") != http.StatusForbidden || read(e, "bob", "/b/x") != http.StatusForbidden {
		t.Fatal("after the expiry, the base and the remaining override are not what is enforced")
	}
	e.AssertReceipts(0, 0, 0)
	code, outcome, body := revokeOverride(e, harness, expiring.Override, "expiry-late-revoke")
	if code != http.StatusConflict || outcome.Reason != "ALREADY_RESOLVED" || outcome.Disposition != store.OverrideExpired {
		t.Fatalf("revocation after the expiry: %d %s", code, body)
	}
	if code, _, body := revokeOverride(e, harness, kept.Override, "expiry-kept-revoke"); code != http.StatusOK {
		t.Fatalf("revocation: %d %s", code, body)
	}
	if s := e.Status(); s.Generation != baseGeneration {
		t.Fatalf("generation %s after all overrides ended, base generation %s", s.Generation, baseGeneration)
	}

	// Revocations racing the expiry, several rounds.
	for round := range 4 {
		o := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 60), `"r1"`, fmt.Sprintf("expiry-race-%02d-xxx", round))
		if round%2 == 1 {
			setOffset(t, offsetFile, time.Until(o.Expires)+10*time.Millisecond)
		}
		code, outcome, body := revokeOverride(e, harness, o.Override, fmt.Sprintf("expiry-race-%02d-rev", round))
		switch {
		case round%2 == 0 && code == http.StatusOK && outcome.Disposition == store.OverrideRevoked:
		case round%2 == 1 && code == http.StatusConflict && outcome.Disposition == store.OverrideExpired:
		default:
			t.Fatalf("round %d: %d %s", round, code, body)
		}
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "every override to end", func() bool { return len(e.Status().Overrides) == 0 })

	events := e.EventsWhen(func(events []map[string]any) bool { return gatewaytest.CountKind(events, "tpo.expired") >= 1 })
	ev := findTransition(events, "tpo.expired", fmt.Sprintf("auto-expire:%d", expiring.Override))
	if ev == nil || ev["actor"] != "controller" || ev["override"] != float64(expiring.Override) || ev["revision"] != float64(1) {
		t.Fatalf("expiry event %v", ev)
	}
	e.Stop()
	for _, o := range storedOverrides(t, e.Database) {
		resolution := fmt.Sprintf("auto-expire:%d", o.ID)
		switch {
		case o.Status == store.OverrideExpired && o.ResolvedBy == "controller" && o.Resolution == resolution:
			// Expired no earlier than its expiry time, and promptly after it.
			if o.ResolvedAt.Before(o.ExpiresAt) || o.ResolvedAt.Sub(o.ExpiresAt) > time.Second {
				t.Fatalf("override %d expired %v after its expiry time", o.ID, o.ResolvedAt.Sub(o.ExpiresAt))
			}
		case o.Status == store.OverrideRevoked && o.ResolvedBy == gatewaytest.HarnessAdmin:
			if !o.ResolvedAt.Before(o.ExpiresAt) {
				t.Fatalf("override %d revoked at or after its expiry time", o.ID)
			}
		default:
			t.Fatalf("override %+v has no single valid disposition", o)
		}
		n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE outcome = 'committed' AND (kind = 'tpo.revoke' OR kind = 'tpo.expire')
			AND id = ?`, o.Resolution)
		if n != 1 {
			t.Fatalf("override %d has %d ending transitions", o.ID, n)
		}
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM transition WHERE outcome = 'committed' AND kind IN ('tpo.revoke', 'tpo.expire')`); n != 6 {
		t.Fatalf("%d ending transitions for 6 overrides", n)
	}
}

// With the expiry timer disabled (fault build), no request sent at or after
// an override's expiry time is admitted under it: the first request that
// sees the expired generation is refused and makes the controller end the
// override, once, however many see it at once. A revocation decided just
// before the expiry time revokes; one decided at or after it finds the
// override expired.
func TestExpiredOverrideAdmitsNothing(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	offsetFile := filepath.Join(t.TempDir(), "wall-offset")
	setOffset(t, offsetFile, 0)
	hold := filepath.Join(e.Dir, "audit-hold")
	e.Start(gatewaytest.Binaries.Fault, "GATEWAY_FAULT=no-deadline-timer", "GATEWAY_WALL_OFFSET="+offsetFile, "GATEWAY_AUDIT_HOLD="+hold)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	o := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 2), `"r1"`, "late-timer-traffic")
	bobToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "bob")
	e.ResetReceivers()
	var admittedBefore, refusedAfter, baseAfter int
	var refusedIDs []string
	for range 3 {
		code, body := e.Request(http.MethodPost, "/a/item", "application/json", `{}`, "Authorization", bobToken)
		if code != http.StatusOK {
			t.Fatalf("write before the controlled expiry step: %d %s, want 200", code, body)
		}
		admittedBefore++
	}
	// The first write that sees the expired generation is refused and wakes
	// the controller; once the expiry outcome is durable, the base answers.
	setOffset(t, offsetFile, time.Until(o.Expires)+10*time.Millisecond)
	reply, answer := e.Exchange(http.MethodPost, "/a/item", "application/json", `{}`, "Authorization", bobToken)
	code, requestID := gatewaytest.RequestID(reply, answer)
	if retry := reply.Header.Get("Retry-After"); code != http.StatusServiceUnavailable || retry != "1" {
		t.Fatalf("first write after the controlled expiry step: %d with Retry-After %q, want 503 with 1", code, retry)
	}
	refusedAfter++
	refusedIDs = append(refusedIDs, requestID)
	e.EventsWhen(func(events []map[string]any) bool {
		return findTransition(events, "tpo.expired", fmt.Sprintf("auto-expire:%d", o.Override)) != nil
	})
	code, body := e.Request(http.MethodPost, "/a/item", "application/json", `{}`, "Authorization", bobToken)
	if code != http.StatusForbidden {
		t.Fatalf("write after the expiry event: %d %s, want 403", code, body)
	}
	baseAfter++
	if admittedBefore == 0 || refusedAfter == 0 || baseAfter == 0 {
		t.Fatalf("admitted before %d, refused after %d, base after %d", admittedBefore, refusedAfter, baseAfter)
	}
	if n := e.A.Count(); n != admittedBefore {
		t.Fatalf("A received %d writes, %d admitted", n, admittedBefore)
	}
	// A 503 not caused by the lapsed generation records no rejection at CAPTURE.
	events := e.EventsWhen(func(events []map[string]any) bool {
		for _, id := range refusedIDs {
			if gatewaytest.FindEvent(events, audit.RequestRejected, id) == nil {
				return false
			}
		}
		return true
	})
	for _, id := range refusedIDs {
		if ev := gatewaytest.FindEvent(events, audit.RequestRejected, id); ev["stage"] != "CAPTURE" {
			t.Fatalf("refused write %s: %v", id, ev)
		}
	}

	// Many requests see the expiry at once; one expiry happens.
	crowded := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 1), `"r1"`, "late-timer-crowded")
	setOffset(t, offsetFile, time.Until(crowded.Expires)+10*time.Millisecond)
	if err := os.WriteFile(hold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, body := e.Get("/b/x", "Authorization", bobToken); code != http.StatusServiceUnavailable {
		t.Fatalf("first read after the controlled expiry step: %d %s, want 503", code, body)
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the held expiry writer", func() bool {
		_, err := os.Stat(hold + ".held")
		return err == nil
	})
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 20 {
		wg.Go(func() {
			<-start
			e.Get("/b/x", "Authorization", bobToken)
		})
	}
	close(start)
	wg.Wait()
	if err := os.Remove(hold); err != nil {
		t.Fatal(err)
	}
	gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the expiry after concurrent requests", func() bool { return len(e.Status().Overrides) == 0 })
	e.EventsWhen(func(events []map[string]any) bool {
		return findTransition(events, "tpo.expired", fmt.Sprintf("auto-expire:%d", crowded.Override)) != nil
	})
	if err := os.Remove(hold + ".held"); err != nil {
		t.Fatal(err)
	}

	// Revocations at the decision instant around the expiry time.
	answers := map[int64]int{}
	for i, offset := range []time.Duration{-40 * time.Millisecond, -10 * time.Millisecond, 0, 10 * time.Millisecond, 40 * time.Millisecond} {
		o := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 60), `"r1"`, fmt.Sprintf("boundary-create-%02d", i))
		var code int
		var disposition, body string
		if i == 0 {
			if err := os.WriteFile(hold, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			answered := make(chan struct{})
			go func() {
				got, outcome, answer := revokeOverride(e, harness, o.Override, fmt.Sprintf("boundary-revoke-%02d", i))
				code, disposition, body = got, outcome.Disposition, answer
				close(answered)
			}()
			t.Cleanup(func() {
				if err := os.Remove(hold); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Errorf("releasing the audit hold: %v", err)
				}
				select {
				case <-answered:
				case <-time.After(36 * time.Second):
					t.Error("the held revocation did not answer")
				}
			})
			gatewaytest.WaitFor(t, time.Now().Add(5*time.Second), "the held revocation writer", func() bool {
				_, err := os.Stat(hold + ".held")
				return err == nil
			})
			setOffset(t, offsetFile, time.Until(o.Expires)+10*time.Millisecond)
			if err := os.Remove(hold); err != nil {
				t.Fatal(err)
			}
			select {
			case <-answered:
			case <-time.After(36 * time.Second):
				t.Fatal("the held revocation did not answer")
			}
		} else {
			if offset >= 0 {
				setOffset(t, offsetFile, time.Until(o.Expires)+10*time.Millisecond)
			}
			got, outcome, answer := revokeOverride(e, harness, o.Override, fmt.Sprintf("boundary-revoke-%02d", i))
			code, disposition, body = got, outcome.Disposition, answer
		}
		switch {
		case offset < 0 && code == http.StatusOK && disposition == store.OverrideRevoked:
		case offset >= 0 && code == http.StatusConflict && disposition == store.OverrideExpired:
		default:
			t.Fatalf("offset %v: %d %s", offset, code, body)
		}
		answers[o.Override] = code
	}

	e.Stop()
	stored := map[int64]store.Override{}
	for _, o := range storedOverrides(t, e.Database) {
		stored[o.ID] = o
		switch o.Status {
		case store.OverrideExpired:
			if o.ResolvedAt.Before(o.ExpiresAt) || o.Resolution != fmt.Sprintf("auto-expire:%d", o.ID) {
				t.Fatalf("expired override %+v", o)
			}
		case store.OverrideRevoked:
			if !o.ResolvedAt.Before(o.ExpiresAt) {
				t.Fatalf("revoked override %+v decided at or after its expiry", o)
			}
		default:
			t.Fatalf("override %+v", o)
		}
	}
	// The stored decision instant, not the send time, decides each answer:
	// resolved before the expiry revokes, at or after it the override expired.
	for id, code := range answers {
		o, found := stored[id]
		if !found {
			t.Fatalf("no stored override for the answered revocation %d", id)
		}
		want := http.StatusConflict
		if o.ResolvedAt.Before(o.ExpiresAt) {
			want = http.StatusOK
		}
		if code != want {
			t.Fatalf("revocation of override %d answered %d, decided %v from its expiry", id, code, o.ResolvedAt.Sub(o.ExpiresAt))
		}
	}
}
