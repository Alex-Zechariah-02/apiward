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

// A published address list always comes with its lookup: a reader never sees a list without an index.
func TestAddressesAndIndexPublishTogether(t *testing.T) {
	first := store.BlockedAddresses{
		"192.0.2.1/32": {Range: "192.0.2.1/32", Prefix: netip.MustParsePrefix("192.0.2.1/32")},
	}
	second := store.BlockedAddresses{
		"198.51.100.1/32": {Range: "198.51.100.1/32", Prefix: netip.MustParsePrefix("198.51.100.1/32")},
		"203.0.113.1/32":  {Range: "203.0.113.1/32", Prefix: netip.MustParsePrefix("203.0.113.1/32")},
	}
	c := &Controller{}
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
		t.Fatal("a published address list had no index")
	}
}
