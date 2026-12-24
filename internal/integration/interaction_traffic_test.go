// Overrides created and revoked while requests flow.

package integration

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Under continuous traffic, overrides are created and revoked repeatedly:
// every request is decided and forwarded by one generation, and a write only
// the grant permits reaches the upstream only under a generation that has
// the grant.
func TestOverridesUnderLoad(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	withGrant := map[string]bool{}
	withoutGrant := map[string]bool{e.Status().Generation: true}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	// halt ends the clients once, also when an assertion ends the test early.
	halt := sync.OnceFunc(func() {
		close(stop)
		wg.Wait()
	})
	const workers = 6
	// One kept connection per worker, as in TestRepeatedSwapsUnderLoad.
	transport := &http.Transport{MaxIdleConnsPerHost: workers}
	t.Cleanup(transport.CloseIdleConnections)
	t.Cleanup(halt)
	var unexpected sync.Map
	var forwarded atomic.Int64
	bobToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "bob")
	aliceToken := "Bearer " + gatewaytest.Issuer.TokenFor(t, "alice")
	for i := range workers {
		write := i%2 == 0
		wg.Go(func() {
			client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				req, err := http.NewRequest(http.MethodGet, "http://"+e.DataAddr+"/a/x", nil)
				req.Header.Set("Authorization", aliceToken)
				if write {
					req, err = http.NewRequest(http.MethodPost, "http://"+e.DataAddr+"/a/item", strings.NewReader(writeBody))
					req.Header.Set("Authorization", bobToken)
					req.Header.Set("Content-Type", "application/json")
				}
				if err != nil {
					unexpected.Store(err.Error(), true)
					continue
				}
				resp, err := client.Do(req)
				if err != nil {
					unexpected.Store(err.Error(), true)
					continue
				}
				_, err = io.Copy(io.Discard, resp.Body)
				if err = errors.Join(err, resp.Body.Close()); err != nil {
					unexpected.Store(err.Error(), true)
				}
				switch {
				case resp.StatusCode == http.StatusOK:
					forwarded.Add(1)
				case resp.StatusCode == http.StatusForbidden && write:
				default:
					unexpected.Store(fmt.Sprintf("write %v: %d", write, resp.StatusCode), true)
				}
			}
		})
	}
	served := e.Status().Generation
	load := traffic{e: e}
	for round := range 6 {
		load.await(served)
		created := e.MustOverride(harness, permitOverride(store.OverrideException, "READER", "write-a", 600), `"r1"`, fmt.Sprintf("load-create-%02d-xxxx", round))
		withGrant[created.Generation] = true
		load.await(created.Generation)
		code, revoked, body := revokeOverride(e, harness, created.Override, fmt.Sprintf("load-revoke-%02d-xxxx", round))
		if code != http.StatusOK {
			t.Fatalf("revocation: %d %s", code, body)
		}
		withoutGrant[revoked.Generation] = true
		served = revoked.Generation
	}
	load.await(served)
	halt()
	unexpected.Range(func(key, _ any) bool {
		t.Errorf("unexpected answer: %v", key)
		return true
	})
	writes, reads := 0, 0
	for _, r := range e.A.Receipts() {
		switch {
		case r.Method == http.MethodPost && withGrant[r.Generation] && r.Headers.Get("X-Gateway-Subject") == "bob":
			writes++
		case r.Method == http.MethodGet && (withGrant[r.Generation] || withoutGrant[r.Generation]):
			reads++
		default:
			t.Fatalf("A received %s by %s under generation %s", r.Method, r.Headers.Get("X-Gateway-Subject"), r.Generation)
		}
	}
	if writes == 0 || reads == 0 {
		t.Fatalf("traffic did not exercise both states: %d writes, %d reads", writes, reads)
	}
	t.Logf("forwarded %d: %d granted writes, %d reads", forwarded.Load(), writes, reads)
}
