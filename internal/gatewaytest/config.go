// The gateway configuration file a deployment runs with, and the default
// policy over its three receivers.

package gatewaytest

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

// testStorage are the security log storage settings of every test
// deployment: a 1 % free-space threshold, so a developer's nearly full disk
// does not evict the files a test counts, the smallest reserve, so parallel
// tests do not each write 64 MiB, and a 10 s sync wait so parallel fsync
// bursts on loaded CI runners do not time out healthy writes. Tests of those
// settings set their own.
func testStorage() map[string]any {
	return map[string]any{"audit_min_free_percent": 1, "audit_reserve_bytes": 1 << 20, "audit_timeout": "10s"}
}

// WriteConfig writes the gateway configuration file of NativeSettings with
// opts applied.
func (e *Env) WriteConfig(opts ConfigOptions) {
	settings := e.NativeSettings()
	gateway := Section(settings, "gateway")
	if opts.JWT != nil {
		gateway["jwt"] = opts.JWT
	}
	maps.Copy(gateway, opts.Audit)
	maps.Copy(gateway, opts.Admin)
	// An unset option leaves the gateway's own default in force.
	if opts.MaxBodyBytes != 0 {
		Section(settings, "data")["max_body_bytes"] = opts.MaxBodyBytes
	}
	if opts.HeaderTimeout != "" {
		Section(settings, "upstream")["response_header_timeout"] = opts.HeaderTimeout
	}
	e.WriteNative(settings)
}

// NativeSettings is the configuration of e's deployment, as the JSON object
// WriteNative writes. A test may change it first.
func (e *Env) NativeSettings() map[string]any {
	gateway := map[string]any{
		"database":       e.Database,
		"audit_log":      e.AuditLog,
		"admin_listen":   e.Admin,
		"metrics_listen": e.Metrics,
		"jwt":            TestTrust(issuertest.Name, issuertest.Audience, e.PublicKey),
	}
	maps.Copy(gateway, testStorage())
	return map[string]any{
		"version": ConfigVersion,
		"gateway": gateway,
		"data":    map[string]any{"listen": e.DataAddr},
	}
}

// Section returns the named object of native settings, created when absent.
func Section(settings map[string]any, name string) map[string]any {
	s, ok := settings[name].(map[string]any)
	if !ok {
		s = map[string]any{}
		settings[name] = s
	}
	return s
}

func (e *Env) WriteNative(settings map[string]any) {
	e.T.Helper()
	document, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		e.T.Fatal(err)
	}
	e.WriteNativeFile(document)
}

// WriteNativeFile writes content, exactly as given, as e's configuration
// file.
func (e *Env) WriteNativeFile(content []byte) {
	e.T.Helper()
	// The one file a started gateway and the admin commands read; each write replaces it whole.
	e.Config = filepath.Join(e.Dir, "gateway.json")
	file, err := os.CreateTemp(e.Dir, ".gateway.json.tmp-*")
	if err != nil {
		e.T.Fatal(err)
	}
	scratch := file.Name()
	defer func() {
		if err := os.Remove(scratch); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.T.Errorf("removing the temporary configuration: %v", err)
		}
	}()
	// Created owner-only: it names the database, audit log, admin listener and token issuer.
	writeErr := file.Chmod(0o600)
	if writeErr == nil {
		_, writeErr = file.Write(content)
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	writeErr = errors.Join(writeErr, file.Close())
	if writeErr != nil {
		e.T.Fatal(writeErr)
	}
	// Renamed into place, so a concurrent reload never reads half a write.
	if err := os.Rename(scratch, e.Config); err != nil {
		e.T.Fatal(err)
	}
}

// Policy builds the standard test policy: /a/* and POST /a/item go to the
// given upstream, /d is denied, and /b/* exists only when withB is set. Every
// operation is public, so routing behaviour is tested without tokens.
func (e *Env) Policy(aTarget *Receiver, withB bool) policy.Policy {
	p := policy.Policy{
		SchemaVersion: policy.SchemaVersion,
		Profile:       policy.ProfileCore,
		Upstreams:     []policy.Upstream{{ID: "A", Dial: e.A.Addr}, {ID: "B", Dial: e.B.Addr}},
		APIs:          []policy.API{{ID: "a", Upstream: aTarget.Name}, {ID: "b", Upstream: "B"}, {ID: "d", Upstream: "A"}},
		Operations: []policy.Operation{
			{ID: "read-a", API: "a", Method: "GET", Target: "/a/*", Access: "allow", Auth: "none"},
			// Under the 16384-byte global default, so an over-size body is refused by this operation's ceiling.
			{ID: "write-a", API: "a", Method: "POST", Target: "/a/item", Access: "allow", Auth: "none", Body: storetest.JSONBody(1024, storetest.AnyObject)},
			{ID: "denied", API: "d", Method: "GET", Target: "/d", Access: "deny", Auth: "none"},
		},
	}
	if withB {
		p.Operations = append(p.Operations, policy.Operation{ID: "read-b", API: "b", Method: "GET", Target: "/b/*", Access: "allow", Auth: "none"})
	}
	return p
}
