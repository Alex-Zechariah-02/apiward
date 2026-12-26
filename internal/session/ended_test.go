// Reports of ended sessions: one for each end that the log names, with its
// reason, and none for a sign-out, an expiry or a refused sign-in.

package session

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestEndedSessionsAreReportedOnce(t *testing.T) {
	t.Parallel()
	const idle, lifetime = time.Minute, time.Hour
	start := time.Now()
	refuse := func(context.Context, Session) error { return errors.New("refused") }
	for name, tt := range map[string]struct {
		act  func(s *Table, older, newer string) error
		want []Reason // of the older session of alice, then of the newer one
	}{
		"another sign-in from the browser": {func(s *Table, _, newer string) error {
			_, _, err := s.Create(t.Context(), "bob", 1, start, accept, newer, newer, "unknown")
			return err
		}, []Reason{silent, Replaced}},
		"the limit": {func(s *Table, _, _ string) error {
			_, _, err := s.Create(t.Context(), "alice", 1, start, accept)
			return err
		}, []Reason{Limited, silent}},
		"the limit and the same browser": {func(s *Table, older, _ string) error {
			_, _, err := s.Create(t.Context(), "alice", 1, start, accept, older)
			return err
		}, []Reason{Replaced, silent}},
		"a new password": {func(s *Table, _, _ string) error {
			s.RevokeAdmin("bob", start)
			s.RevokeAdmin("alice", start)
			s.RevokeAdmin("alice", start)
			return nil
		}, []Reason{Changed, Changed}},
		"lost access": {func(s *Table, older, _ string) error {
			s.Revoke(older, start)
			s.Revoke(older, start)
			return nil
		}, []Reason{Changed, silent}},
		"a refused sign-in": {func(s *Table, older, _ string) error {
			if _, _, err := s.Create(t.Context(), "alice", 1, start, refuse, older); err == nil {
				return errors.New("the refused sign-in succeeded")
			}
			return nil
		}, []Reason{silent, silent}},
		"a sign-out": {func(s *Table, older, _ string) error {
			if !s.SignOut(older) || s.SignOut(older) {
				return errors.New("want only the first sign-out to end the session")
			}
			return nil
		}, []Reason{silent, silent}},
		"an expiry that a lookup finds": {func(s *Table, older, _ string) error {
			if _, reason := s.Lookup(older, start.Add(idle)); reason != "expired" {
				return errors.New("lookup: " + reason)
			}
			return nil
		}, []Reason{silent, silent}},
		"an expiry before a sign-in": {func(s *Table, older, newer string) error {
			_, _, err := s.Create(t.Context(), "alice", 1, start.Add(lifetime), accept, older, newer)
			return err
		}, []Reason{silent, silent}},
		"an expiry before a new password": {func(s *Table, _, _ string) error {
			s.RevokeAdmin("alice", start.Add(idle))
			return nil
		}, []Reason{silent, silent}},
		"an expiry before lost access": {func(s *Table, older, _ string) error {
			s.Revoke(older, start.Add(idle))
			return nil
		}, []Reason{silent, silent}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var s *Table
			var got []Ended
			s = New(idle, lifetime, 2, func(e Ended) {
				if s.mu.TryLock() {
					s.mu.Unlock()
				} else {
					t.Error("reported under the table lock")
				}
				got = append(got, e)
			})
			older, first, err := s.Create(t.Context(), "alice", 1, start.Add(-time.Second), accept)
			if err != nil {
				t.Fatal(err)
			}
			newer, second, err := s.Create(t.Context(), "alice", 1, start, accept)
			if err != nil {
				t.Fatal(err)
			}
			if err := tt.act(s, older, newer); err != nil {
				t.Fatal(err)
			}
			var want []Ended
			for i, held := range []Session{first, second} {
				if tt.want[i] != silent {
					want = append(want, Ended{Admin: "alice", Reference: held.Reference, Reason: tt.want[i]})
				}
			}
			// One act ends sessions in any order.
			if len(got) != len(want) || slices.ContainsFunc(want, func(e Ended) bool { return !slices.Contains(got, e) }) {
				t.Errorf("reported %+v, want %+v", got, want)
			}
		})
	}
}
