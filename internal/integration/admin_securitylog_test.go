// Security log export and endpoint tests.

package integration

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// The endpoint needs the history permission, reads the real audit files and
// says what it searched.
func TestAdminSecurityLog(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	resp, _ := e.Exchange("GET", "/a/x", "", "", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "bob"))
	ref := resp.Header.Get("X-Request-Id")
	e.Get("/a/x")
	var page struct {
		Items         []map[string]any `json:"items"`
		Complete      bool             `json:"complete"`
		FilesSearched []string         `json:"files_searched"`
		FilesMissing  []string         `json:"files_missing"`
	}
	var code int
	var body string
	// A search shows a record once its sync has ended.
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the request in a search", func() bool {
		code, body, _ = e.As(admin, "GET", "/admin/security-log?ref="+ref, "")
		return strings.Contains(body, ref)
	})
	if code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 1 || page.Items[0]["subject"] != "bob" || page.Items[0]["decision"] != "allowed" || !page.Complete || len(page.FilesSearched) == 0 || page.FilesMissing == nil {
		t.Fatalf("search by ref: %d %s", code, body)
	}
	if strings.Contains(body, "Bearer") {
		t.Fatal("the search results hold a bearer credential")
	}
	var csvBody string
	var header http.Header
	gatewaytest.WaitFor(t, time.Now().Add(10*time.Second), "the refused request in an export", func() bool {
		code, csvBody, header = e.As(admin, "GET", "/admin/security-log?decision=refused&format=csv", "")
		return strings.Contains(csvBody, ",refused,")
	})
	if code != http.StatusOK || !strings.HasPrefix(header.Get("Content-Type"), "text/csv") || !strings.HasPrefix(csvBody, "time,request_id,decision") || !strings.Contains(csvBody, ",refused,401,") {
		t.Errorf("csv export: %d %s", code, csvBody)
	}
	if strings.Contains(csvBody, "Bearer") {
		t.Fatalf("credential in the csv export: %s", csvBody)
	}
	// An account ID may be as long as a token's subject, so 128 characters search and 129 do not.
	if code, body, _ := e.As(admin, "GET", "/admin/security-log?subject="+strings.Repeat("a", 128), ""); code != http.StatusOK {
		t.Errorf("128-character subject: %d %s", code, body)
	}
	for _, query := range []string{"limit=0", "limit=101", "decision=maybe", "from=yesterday", "after=!!", "format=xml", "subject=" + strings.Repeat("a", 129)} {
		if code, body, _ := e.As(admin, "GET", "/admin/security-log?"+query, ""); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", query, code, body)
		}
	}
	reader, _ := addAdmin(e, gatewaytest.Binaries.Plain, "viewer", "read")
	if code, body, _ := e.As(reader, "GET", "/admin/security-log", ""); code != http.StatusForbidden {
		t.Errorf("without the history permission: %d %s", code, body)
	}
}

// A crash after durable admission and before any outcome leaves a
// request.outcome_unknown record on restart; the security log lists it as
// decision=unknown and excludes it from decision=refused.
func TestAdminSecurityLogCrashReconciledUnknown(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{})
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-entered:
		default:
			close(entered)
		}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer slow.Close()

	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.PolicyWithUpstream(slow.Listener.Addr().String()), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	done := make(chan struct{})
	go func() {
		defer close(done)
		client := &http.Client{Timeout: 5 * time.Second}
		resp, err := client.Get("http://" + e.DataAddr + "/z")
		if err == nil {
			if closeErr := resp.Body.Close(); closeErr != nil {
				t.Logf("closing interrupted response: %v", closeErr)
			}
		}
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("upstream never received the admitted request")
	}

	e.Stop()
	close(release)
	<-done

	e.Start(gatewaytest.Binaries.Plain)
	events := e.EventsWhen(func(events []map[string]any) bool {
		return gatewaytest.CountKind(events, "audit.reconciled") >= 1 && gatewaytest.CountKind(events, audit.RequestUnknown) >= 1
	})
	var ref string
	for _, ev := range events {
		if ev["kind"] == audit.RequestUnknown {
			if id, ok := ev["request_id"].(string); ok {
				ref = id
				break
			}
		}
	}
	if ref == "" {
		t.Fatalf("no request.outcome_unknown after crash restart: %v", events)
	}

	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, body, _ := e.As(admin, "GET", "/admin/security-log?decision=unknown", "")
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &page) != nil || len(page.Items) != 1 || page.Items[0]["request_id"] != ref || page.Items[0]["decision"] != "unknown" || page.Items[0]["stage"] != "forward" {
		t.Fatalf("security-log?decision=unknown: %d %s", code, body)
	}
	if code, body, _ := e.As(admin, "GET", "/admin/security-log?decision=refused", ""); code != http.StatusOK || strings.Contains(body, ref) {
		t.Fatalf("security-log?decision=refused included %s: %d %s", ref, code, body)
	}
}
