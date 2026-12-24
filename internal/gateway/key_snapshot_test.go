// Requests through the controller, enforcement and proxy across a key reload.

package gateway

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

type reloadAuthority struct {
	*controller.Controller
	reload func()
}

func (a reloadAuthority) Blocked() *store.BlockedAccounts {
	a.reload()
	return a.Controller.Blocked()
}

func TestRequestKeepsCapturedKeysAcrossReload(t *testing.T) {
	t.Parallel()
	for _, pooled := range []bool{false, true} {
		name := "unpooled"
		if pooled {
			name = "pooled"
		}
		t.Run(name, func(t *testing.T) {
			checkKeySnapshot(t, pooled)
		})
	}
}

func checkKeySnapshot(t *testing.T, pooled bool) {
	t.Helper()
	e := gatewaytest.NewEnv(t)
	upstream, ca := snapshotUpstream(t, e.Dir)
	p := e.ProtectedPolicy()
	p.SchemaVersion = policy.LatestSchemaVersion
	p.Upstreams[0] = policy.Upstream{ID: "A", URL: upstream.URL, TLS: "pin"}
	gatewaytest.Seed(t, e.Database, p, gatewaytest.SeedOptions{})

	previous := snapshotNetwork(t, "")
	next := snapshotNetwork(t, ca)
	oldSigner := snapshotSigner(t, e.Dir, "old")
	newSigner := snapshotSigner(t, e.Dir, "new")
	issuer := issuertest.New(2048)
	public := filepath.Join(e.Dir, "rotated.pem")
	if err := os.WriteFile(public, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	trust := gatewaytest.TestTrust(issuertest.Name, issuertest.Audience, public)
	cfg := controllerConfig(e)
	cfg.Network = previous
	cfg.Signer = oldSigner
	cfg.ReloadKeys = func() (controller.Reload, error) {
		return controller.Reload{Trust: trust, Network: next, Signer: newSigner, Record: audit.Event{Kind: reloadedKind, Digest: "read-digest"}}, nil
	}
	c, _ := own(e, cfg)
	// The first token is already verified when its account lookup triggers the reload.
	reload := sync.OnceFunc(func() {
		record := store.TransitionRecord{ID: "key-snapshot-reload", Actor: "operator"}
		if body, status := c.ReloadKeys(t.Context(), record); status != http.StatusOK {
			t.Errorf("reloading keys: %d %s", status, body)
		}
	})
	pool := forward.PoolSettings{}
	if pooled {
		pool = forward.PoolSettings{MaxIdle: 1, IdleTimeout: forwardTimeouts.ReadIdle}
	}
	proxy, err := forward.NewUpstreamProxy(forwardTimeouts, pool, c.Network, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	var assertion string
	var failure error
	h, err := pipeline.New(pipeline.Deps{
		Authority: reloadAuthority{c, reload}, Audit: c.Audit(), Observations: c.Observations(),
		Limiter: pipeline.NewLimiter(policy.DefaultRateCounters), Clock: pipeline.NewClock(), AuditTimeout: c.Settings().AuditTimeout,
		Forward: func(w http.ResponseWriter, r *http.Request) error {
			assertion = r.Header.Get(policy.AssertionHeader)
			failure = proxy.Forward(w, r)
			return failure
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	oldToken := gatewaytest.Issuer.TokenFor(t, "alice")
	for _, tc := range []struct {
		name, token, key, reason string
		status                   int
	}{
		{"request spanning reload", oldToken, oldSigner.KeyID(), "certificate_invalid", http.StatusBadGateway},
		{"request with retired token", oldToken, "", "", http.StatusUnauthorized},
		{"request after reload", issuer.TokenFor(t, "alice"), newSigner.KeyID(), "", http.StatusNoContent},
	} {
		assertion, failure = "", nil
		req := httptest.NewRequest(http.MethodGet, "/a/x", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != tc.status || forward.FailureReason(failure) != tc.reason {
			t.Errorf("%s: key snapshot gave HTTP %d and forwarding reason %q, want %d and %q", tc.name, res.Code, forward.FailureReason(failure), tc.status, tc.reason)
		}
		if kid := assertionKey(t, assertion); kid != tc.key {
			t.Errorf("%s: assertion used key %q, want captured key %q", tc.name, kid, tc.key)
		}
	}
	recorded := func(events []map[string]any) bool {
		return slices.ContainsFunc(events, func(ev map[string]any) bool { return ev["kind"] == reloadedKind && ev["sha256"] == "read-digest" })
	}
	if !recorded(e.EventsWhen(recorded)) {
		t.Error("the applied reload left no gateway.reloaded record")
	}
}

// A reload that reads no upstream network is refused, and the served
// network stays.
func TestKeysReloadRefusesMissingNetwork(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	previous := snapshotNetwork(t, "")
	cfg := controllerConfig(e)
	cfg.Network = previous
	cfg.ReloadKeys = func() (controller.Reload, error) { return controller.Reload{}, nil }
	c, _ := own(e, cfg)
	record := store.TransitionRecord{ID: "missing-network-reload", Actor: "operator"}
	if body, status := c.ReloadKeys(t.Context(), record); status == http.StatusOK {
		t.Fatalf("reload without a network answered %d %s, want a refusal", status, body)
	}
	if c.Keys().Network != previous {
		t.Fatal("a refused reload replaced the served network")
	}
}

// A reload that reads no signer keeps the running one.
func TestKeysReloadKeepsSigner(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	network, signer := snapshotNetwork(t, ""), snapshotSigner(t, e.Dir, "running")
	cfg := controllerConfig(e)
	cfg.Network, cfg.Signer = network, signer
	cfg.ReloadKeys = func() (controller.Reload, error) {
		return controller.Reload{Trust: cfg.JWT, Network: network}, nil
	}
	c, _ := own(e, cfg)
	before := c.Verifier()
	if body, status := c.ReloadKeys(t.Context(), store.TransitionRecord{ID: "unsigned-reload", Actor: "operator"}); status != http.StatusOK {
		t.Fatalf("reload: %d %s", status, body)
	}
	if c.Verifier() == before || c.Signer() != signer {
		t.Fatalf("after the reload: verifier replaced %v, signer kept %v", c.Verifier() != before, c.Signer() == signer)
	}
}

func snapshotUpstream(t *testing.T, dir string) (*httptest.Server, string) {
	t.Helper()
	cert, key := filepath.Join(dir, "upstream.crt"), filepath.Join(dir, "upstream.key")
	writeCertificate(t, cert, key, "127.0.0.1", 1)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s, cert
}

func snapshotNetwork(t *testing.T, ca string) *forward.Network {
	t.Helper()
	n, err := forward.LoadNetwork(false, []forward.ProfileSettings{{ID: "pin", CAFile: ca}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func snapshotSigner(t *testing.T, dir, name string) *pipeline.Signer {
	t.Helper()
	key := filepath.Join(dir, name+".key")
	writeCertificate(t, filepath.Join(dir, name+".crt"), key, "127.0.0.1", 1)
	s, err := pipeline.LoadSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func assertionKey(t *testing.T, assertion string) string {
	t.Helper()
	if assertion == "" {
		return ""
	}
	encoded, _, _ := strings.Cut(assertion, ".")
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var header struct{ Kid string }
	if err := json.Unmarshal(data, &header); err != nil {
		t.Fatal(err)
	}
	return header.Kid
}
