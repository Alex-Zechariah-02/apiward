// The read-only capture of the generation and stored authority.

package controller

import (
	"context"
	"log/slog"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// A read-only capture does not wait for the mutation lock while nothing
// changes, so an impact preview never queues behind a publication.
func TestCaptureWithoutLock(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.mu.Lock()
	defer c.mu.Unlock()
	captured := make(chan error, 1)
	go func() {
		g, a, err := c.Capture(context.Background())
		if err == nil && (g == nil || a.Revision != g.Revision()) {
			t.Errorf("captured %v with revision %d", g, a.Revision)
		}
		captured <- err
	}()
	select {
	case err := <-captured:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the capture waited for the mutation lock")
	}
}

// asked is a context that closes used when a database read first asks it.
type asked struct {
	context.Context
	once *sync.Once
	used chan struct{}
}

func (a asked) Done() <-chan struct{} {
	a.once.Do(func() { close(a.used) })
	return a.Context.Done()
}

// An observation that starts between a commit and its publication waits for
// the publication: it never pairs the stored policy with the earlier served one.
func TestObserveWaitsForPublication(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	c.mu.Lock()
	unlock := sync.OnceFunc(c.mu.Unlock)
	defer unlock()
	change := store.RevisionChange{Parent: 1, Origin: store.KindPublish, Document: mustJSON(storetest.Protected()), Actor: "admin", Mode: store.ModeNormal}
	record := store.TransitionRecord{ID: "next-policy", Kind: store.KindPublish, Actor: "admin", Target: "policy", Digest: "next"}
	revision, err := c.store.CommitRevision(t.Context(), record, change, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := asked{Context: t.Context(), once: new(sync.Once), used: make(chan struct{})}
	observed := make(chan Observation, 1)
	go func() { observed <- c.Observe(ctx) }()
	<-ctx.used
	select {
	case seen := <-observed:
		t.Fatalf("observed served revision %d with stored revision %d", seen.Generation.Revision(), seen.Authority.Revision)
	case <-time.After(200 * time.Millisecond):
	}
	a, err := c.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	c.publishGeneration(c.compileAuthority(a))
	unlock()
	seen := <-observed
	if seen.Err != nil || seen.Generation.Revision() != revision || seen.Authority.Revision != revision || seen.Changes != c.Changes() {
		t.Errorf("after the publication of revision %d: %+v", revision, seen)
	}
}

// Settings returns slices a caller cannot mutate inside the controller.
func TestSettingsClonesSlices(t *testing.T) {
	e := newEnv(t)
	cfg := e.controllerConfig()
	cfg.IgnoredReads = []string{"/admin/status"}
	kid := cfg.JWT.Keys[0].Kid
	c, err := Prepare(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}

	changed := c.Settings()
	changed.IgnoredReads[0] = "/admin/changed"
	changed.JWT.Keys[0].Kid = "changed"

	again := c.Settings()
	if again.IgnoredReads[0] != "/admin/status" {
		t.Fatalf("ignored read %q", again.IgnoredReads[0])
	}
	if again.JWT.Keys[0].Kid != kid {
		t.Fatalf("key ID %q", again.JWT.Keys[0].Kid)
	}
}

// Reads is nil before Open and after Stop, when no usable store may be served.
func TestReadsNilBeforeOpenAndAfterStop(t *testing.T) {
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Policy(false), storetest.Options{})
	c, err := Prepare(e.controllerConfig(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Stop(); err != nil {
			t.Errorf("stopping the controller: %v", err)
		}
	})
	if c.Reads() != nil {
		t.Fatal("Reads before Open")
	}
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	if c.Reads() == nil {
		t.Fatal("no Reads after Open")
	}
	if err := c.Stop(); err != nil {
		t.Fatal(err)
	}
	if c.Reads() != nil {
		t.Fatal("Reads after Stop")
	}
}

// A published address list always comes with its own lookup: a reader never sees
// a list without an index, or with the index of another list.
func TestAddressesAndIndexPublishTogether(t *testing.T) {
	block := func(text string) store.BlockedAddress {
		return store.BlockedAddress{Prefix: netip.MustParsePrefix(text)}
	}
	first := store.BlockedAddresses{}.With(block("192.0.2.1/32"))
	second := store.BlockedAddresses{}.With(block("198.51.100.1/32")).With(block("203.0.113.1/32"))
	c := &Controller{}
	// paired reports whether one snapshot's index blocks its list and no other address.
	paired := func(s *addressSnapshot) bool {
		for _, text := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1", "192.0.2.2"} {
			_, listed := s.list.Find(text + "/32")
			if s.index.Blocks(netip.MustParseAddr(text), time.Now()) != listed {
				return false
			}
		}
		return true
	}
	const rounds = 500
	start := make(chan struct{})
	torn := atomic.Bool{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			for range rounds {
				if c.Addresses() != nil && c.AddressIndex() == nil {
					torn.Store(true)
				}
				if s := c.addresses.Load(); s != nil && !paired(s) {
					torn.Store(true)
				}
				runtime.Gosched()
			}
		})
	}
	for _, list := range []store.BlockedAddresses{first, second} {
		wg.Go(func() {
			<-start
			for range rounds {
				c.publishAddresses(list)
				runtime.Gosched()
			}
		})
	}
	close(start)
	wg.Wait()
	if torn.Load() {
		t.Fatal("a published address list had no index, or another list's")
	}
	if last := c.addresses.Load(); last == nil || last.list.Len() == 0 || !paired(last) {
		t.Fatalf("the last publication is %+v, want a list with its index", last)
	}
}

// A stored policy that is absent is an error, never an empty policy.
func TestStoredPolicyNeedsRevision(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	storetest.Seed(t, e.database, storetest.Protected(), storetest.Options{})
	c := e.own(e.controllerConfig())
	p, err := StoredPolicy(t.Context(), c.Reads(), 1, policy.Limits{}, nil)
	if err != nil || len(p.Operations) != len(storetest.Protected().Operations) {
		t.Fatalf("revision 1: %d operations, %v", len(p.Operations), err)
	}
	if _, err := StoredPolicy(t.Context(), c.Reads(), 2, policy.Limits{}, nil); err == nil {
		t.Fatal("an absent revision was read as a policy")
	}
}
