// Parity of the access checker with the request handler: the same request gets
// the same answer from both.

package pipeline

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// blockingAuthority is a keyedAuthority with a list of blocked accounts.
type blockingAuthority struct {
	keyedAuthority
	blocked store.BlockedAccounts
}

func (a blockingAuthority) Blocked() *store.BlockedAccounts { return &a.blocked }

// The access checker answers as the handler does: the same decision, refusing
// check, error code, kept and ignored roles, and forwarded path.
func TestDecideMatchesHandler(t *testing.T) {
	t.Parallel()
	const subject = "staff-01"
	operation := func(id, target string, access policy.Access, auth policy.Auth) policy.Operation {
		return policy.Operation{ID: id, API: "a", Method: http.MethodGet, Target: target, Access: access, Auth: auth}
	}
	g, err := compile.Compile(policy.Policy{
		SchemaVersion: policy.SchemaVersion, Profile: policy.ProfileCore,
		Upstreams: []policy.Upstream{{ID: "A", Dial: "127.0.0.1:9"}},
		APIs:      []policy.API{{ID: "a", Upstream: "A", Forward: &policy.Forward{StripPrefix: "/a", AddPrefix: "/v1"}}},
		Roles:     []policy.Role{{ID: "READER"}, {ID: "OTHER"}},
		Operations: []policy.Operation{
			operation("open", "/a/open", "allow", "none"),
			operation("shut", "/a/shut", "deny", "required"),
			operation("read", "/a/items/*", "allow", "required"),
		},
		Permits: []policy.Permit{{Role: "READER", Operation: "read"}},
	}, 1, time.Time{}, policy.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	verifier := testVerifier(t)
	// The check each refusing stage and code stands for.
	checks := map[[2]string]string{
		{"ROUTE", "not_found"}: "route", {"ROUTE", "method_not_allowed"}: "route", {"ACCESS", "forbidden"}: "access",
		{"RBAC", "account_blocked"}: "blocked", {"RBAC", "forbidden"}: "role",
	}
	for _, tc := range []struct {
		name, method, path string
		roles              []string
		blocked            bool
		check              string
	}{
		{"no route", "GET", "/a/none", []string{"READER"}, false, "route"},
		{"no method", "POST", "/a/open", []string{"READER"}, false, "route"},
		{"denied, blocked and no permit", "GET", "/a/shut", []string{"OTHER"}, true, "access"},
		{"public, blocked", "GET", "/a/open", []string{"OTHER"}, true, ""},
		{"permitted", "GET", "/a/items/7", []string{"READER", "UNKNOWN"}, false, ""},
		{"no permit", "GET", "/a/items/7", []string{"OTHER", "UNKNOWN"}, false, "role"},
		{"no role", "GET", "/a/items/7", nil, false, "role"},
		{"blocked", "GET", "/a/items/7", []string{"READER"}, true, "blocked"},
		{"blocked and no permit", "GET", "/a/items/7", []string{"OTHER"}, true, "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			question, field := compile.NewQuestion(tc.method, tc.path, "", nil, tc.roles)
			if field != "" {
				t.Fatalf("question refused at %s", field)
			}
			answer := g.Decide(question, func() bool { return tc.blocked })
			if answer.Check != tc.check {
				t.Fatalf("checker refused at %q, want %q", answer.Check, tc.check)
			}

			var blocked store.BlockedAccounts
			if tc.blocked {
				blocked = blocked.With(store.BlockedAccount{Subject: subject})
			}
			path := filepath.Join(t.TempDir(), "audit.log")
			log := audit.OpenAudit(path, audit.Settings{MaxBytes: 1 << 20, MaxFiles: 2})
			forwarded := ""
			h, err := New(Deps{
				Authority:    blockingAuthority{keyedAuthority{fixedAuthority{g}, KeySnapshot{Verifier: verifier}}, blocked},
				Audit:        log,
				Observations: monitor.New(policy.DefaultWindow, policy.DefaultAPIs),
				Limiter:      NewLimiter(policy.DefaultRateCounters),
				Clock:        NewClock(),
				AuditTimeout: time.Second,
				Forward: func(w http.ResponseWriter, r *http.Request) error {
					if d, ok := forward.Bound(r.Context()); ok {
						forwarded = d.Path()
					}
					w.WriteHeader(http.StatusOK)
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(tc.method, tc.path, nil)
			claims := issuertest.ValidClaims(subject)
			claims["roles"] = append([]string{}, tc.roles...)
			request.Header.Set("Authorization", "Bearer "+issuer.Token(t, claims))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, request)
			if err := log.Close(t.Context()); err != nil {
				t.Fatal(err)
			}

			records, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var event struct {
				RequestID string   `json:"request_id"`
				Stage     string   `json:"stage"`
				Roles     []string `json:"roles"`
				Ignored   []string `json:"ignored_roles"`
			}
			for line := range bytes.Lines(records) {
				if bytes.Contains(line, []byte(rec.Header().Get(compile.RequestIDHeader))) {
					if err := json.Unmarshal(line, &event); err != nil {
						t.Fatal(err)
					}
				}
			}
			if event.RequestID == "" {
				t.Fatal("the request left no record")
			}
			var refusal struct {
				Error string `json:"error"`
			}
			if allowed := rec.Code == http.StatusOK; allowed != answer.Allowed || forwarded != answer.Forwarded {
				t.Fatalf("handler answered %d and forwarded %q, checker %+v", rec.Code, forwarded, answer)
			} else if !allowed {
				if err := json.Unmarshal(rec.Body.Bytes(), &refusal); err != nil {
					t.Fatal(err)
				}
			}
			if check := checks[[2]string{event.Stage, refusal.Error}]; !answer.Allowed && (check != answer.Check || refusal.Error != answer.Code) {
				t.Errorf("handler refused at %s with %s, checker at %s with %s", event.Stage, refusal.Error, answer.Check, answer.Code)
			}
			if !slices.Equal(event.Roles, answer.Roles) || !slices.Equal(event.Ignored, answer.Ignored) {
				t.Errorf("handler kept roles %v and ignored %v, checker %v and %v", event.Roles, event.Ignored, answer.Roles, answer.Ignored)
			}
		})
	}
}
