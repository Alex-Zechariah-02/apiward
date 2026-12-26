// Session table bounds: one administrator's cap ends that administrator's
// oldest session, others keep theirs, and only live sessions are counted.

package session

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

func TestPerAdminCap(t *testing.T) {
	start := time.Unix(1000, 0)
	s := New(time.Hour, 8*time.Hour, 2, unreported)
	first, _, err := s.Create(t.Context(), "alice", 1, start, accept)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	second, _, err := s.Create(t.Context(), "alice", 1, start.Add(time.Second), accept)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	bob, _, err := s.Create(t.Context(), "bob", 1, start.Add(2*time.Second), accept)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	held, reason := s.Lookup(first, start.Add(3*time.Second))
	if reason != "" || s.Count(start.Add(3*time.Second)) != 3 {
		t.Fatalf("setup: %q", reason)
	}
	closed := held.Closed()
	third, _, err := s.Create(t.Context(), "alice", 1, start.Add(4*time.Second), accept)
	if err != nil {
		t.Fatalf("sign-in at the cap: %v", err)
	}
	now := start.Add(5 * time.Second)
	if _, reason := s.Lookup(first, now); reason != "no_session" {
		t.Fatalf("oldest session: %q, want ended", reason)
	}
	select {
	case <-closed:
	default:
		t.Fatal("the ended session was not closed for its readers")
	}
	for _, token := range []string{second, third, bob} {
		if _, reason := s.Lookup(token, now); reason != "" {
			t.Fatalf("a newer or another administrator's session ended: %q", reason)
		}
	}
	if n := s.Count(now); n != 3 {
		t.Fatalf("%d sessions, want 3", n)
	}
}

func TestGlobalBound(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New(time.Hour, 8*time.Hour, 1, unreported)
	for i := range Max {
		if _, _, err := s.Create(t.Context(), string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676)), 1, now, accept); err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
	}
	if _, _, err := s.Create(t.Context(), "another", 1, now, accept); !errors.Is(err, ErrFull) {
		t.Fatalf("past the global bound: %v, want ErrFull", err)
	}
	// An administrator at its own limit replaces its oldest session, so a
	// full table does not refuse it.
	if _, _, err := s.Create(t.Context(), "aaa", 1, now, accept); err != nil {
		t.Fatalf("an administrator at its own limit in a full table: %v", err)
	}
}

// Count reports live sessions only, and ending them closes them.
func TestCountLive(t *testing.T) {
	start := time.Unix(1000, 0)
	s := New(time.Minute, 8*time.Hour, 8, unreported)
	token, _, err := s.Create(t.Context(), "alice", 1, start, accept)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	held, reason := s.Lookup(token, start)
	if reason != "" {
		t.Fatalf("setup: %q", reason)
	}
	if _, _, err := s.Create(t.Context(), "bob", 1, start.Add(30*time.Second), accept); err != nil {
		t.Fatalf("setup: %v", err)
	}
	if n := s.Count(start.Add(30 * time.Second)); n != 2 {
		t.Fatalf("%d live sessions, want 2", n)
	}
	if n := s.Count(start.Add(70 * time.Second)); n != 1 {
		t.Fatalf("%d sessions after alice's idle end, want 1", n)
	}
	select {
	case <-held.Closed():
	default:
		t.Fatal("an ended session counted out was not closed")
	}
}

// A session ends at its idle bound after its last activity, and a session kept
// busy still ends at its absolute lifetime; both bounds are exclusive.
func TestIdleAndLifetimeBounds(t *testing.T) {
	start := time.Unix(1000, 0)
	s := New(time.Minute, 3*time.Minute, 8, unreported)
	idle, _, err := s.Create(t.Context(), "alice", 1, start, accept)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := s.Lookup(idle, start.Add(59*time.Second)); reason != "" {
		t.Fatalf("before the idle bound: %q", reason)
	}
	if _, reason := s.Lookup(idle, start.Add(59*time.Second+time.Minute)); reason != "expired" {
		t.Fatalf("at the idle bound after the last activity: %q", reason)
	}
	busy, _, err := s.Create(t.Context(), "bob", 1, start, accept)
	if err != nil {
		t.Fatal(err)
	}
	for at := start.Add(50 * time.Second); at.Before(start.Add(3 * time.Minute)); at = at.Add(50 * time.Second) {
		if _, reason := s.Lookup(busy, at); reason != "" {
			t.Fatalf("busy session after %s: %q", at.Sub(start), reason)
		}
	}
	if _, reason := s.Lookup(busy, start.Add(3*time.Minute)); reason != "expired" {
		t.Fatalf("at the lifetime: %q", reason)
	}
}

func unreported(Ended) {}

func accept(context.Context, Session) error { return nil }

// A sign-in that replaces the browser's own session ends no other one, and a
// refused sign-in ends none.
func TestSignInReplacesOwnSession(t *testing.T) {
	t.Parallel()
	start := time.Now()
	s := New(time.Hour, time.Hour, 2, unreported)
	signIn := func(at time.Duration, commit func(context.Context, Session) error, prior ...string) string {
		t.Helper()
		token, _, err := s.Create(t.Context(), "alice", 1, start.Add(at), commit, prior...)
		if issued := token != ""; issued != (err == nil) {
			t.Fatalf("issued %v, error %v", issued, err)
		}
		return token
	}
	other, own := signIn(0, accept), signIn(time.Second, accept)
	refused := func(context.Context, Session) error { return errors.New("refused") }
	if token := signIn(2*time.Second, refused, own); token != "" || !s.Active(other, start) || !s.Active(own, start) {
		t.Fatal("a refused sign-in ended a session")
	}
	fresh := signIn(3*time.Second, accept, own, "unknown")
	if !s.Active(other, start) || s.Active(own, start) || !s.Active(fresh, start) {
		t.Fatalf("other device %v, own %v, new %v", s.Active(other, start), s.Active(own, start), s.Active(fresh, start))
	}
	for i := s.Count(start); i < Max; i++ {
		if _, _, err := s.Create(t.Context(), "team"+strconv.Itoa(i), 1, start, accept); err != nil {
			t.Fatal(err)
		}
	}
	if token := signIn(4*time.Second, accept, fresh); token == "" {
		t.Fatal("a full table refused a sign-in that frees a place")
	}
}
