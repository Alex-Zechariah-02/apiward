// These tests exercise the fixtures in process, without the gateway, to
// establish what each operation does on its own. The gateway integration
// tests replay the same catalogue through the real proxy.

package testfixture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func loadCatalogue(t *testing.T) Catalogue {
	t.Helper()
	c, err := LoadCatalogue()
	if err != nil {
		t.Fatalf("catalogue: %v", err)
	}
	return c
}

func TestSeedMatchesCatalogue(t *testing.T) {
	c := loadCatalogue(t)
	if len(c.Fixtures) != 3 {
		t.Fatalf("catalogue lists %d fixtures, want exactly 3", len(c.Fixtures))
	}
	for _, f := range c.Fixtures {
		s, err := New(f.Service)
		if err != nil {
			t.Fatal(err)
		}
		state := s.state()
		if state.Version != f.Version || state.SHA256 != f.SeedSHA256 {
			t.Errorf("%s seed: version %s sha256 %s, catalogue %s %s", f.Service, state.Version, state.SHA256, f.Version, f.SeedSHA256)
		}
	}
}

func TestCatalogueOperationsExist(t *testing.T) {
	c := loadCatalogue(t)
	declared := map[string]bool{}
	for _, f := range c.Fixtures {
		s := service(t, f.Service)
		for _, op := range s.operations {
			declared[op.id] = true
		}
	}
	for _, op := range c.Operations {
		if !declared[op.ID] {
			t.Errorf("catalogue operation %s is not implemented by any fixture", op.ID)
		}
		delete(declared, op.ID)
	}
	for id := range declared {
		t.Errorf("fixture operation %s is missing from the catalogue", id)
	}
}

// TestScenariosInProcess replays the catalogue sequence against fresh
// fixtures and checks each step against its expected outcome.
func TestScenariosInProcess(t *testing.T) {
	c := loadCatalogue(t)
	services := map[string]*Service{}
	apis := map[string]string{}
	for _, op := range c.Operations {
		apis[op.ID] = op.API
	}
	for _, f := range c.Fixtures {
		services[f.Service] = service(t, f.Service)
	}
	roles := map[string]string{}
	for _, s := range c.Subjects {
		roles[s.ID] = strings.Join(s.Roles, ",")
	}

	for _, sc := range c.Scenarios {
		s := services[apis[sc.Operation]]
		before := s.state().SHA256
		recorded := len(s.receipts)

		req := httptest.NewRequest(sc.Method, sc.Path, bytes.NewReader(sc.Body))
		if len(sc.Body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		// In place of the gateway, set the trusted identity it would forward.
		if sc.Subject != "" {
			req.Header.Set("X-Gateway-Subject", sc.Subject)
			req.Header.Set("X-Gateway-Roles", roles[sc.Subject])
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)

		if len(s.receipts) != recorded+1 {
			t.Fatalf("%s: %d receipts after one request, want %d", sc.Name, len(s.receipts), recorded+1)
		}
		receipt := s.receipts[len(s.receipts)-1]
		changed := s.state().SHA256 != before
		switch {
		case rec.Code != sc.Status:
			t.Errorf("%s: status %d, want %d (%s)", sc.Name, rec.Code, sc.Status, rec.Body)
		case receipt.Operation != sc.Operation:
			t.Errorf("%s: fixture ran %q, want %q", sc.Name, receipt.Operation, sc.Operation)
		case changed != sc.ChangesState:
			t.Errorf("%s: state changed %v, want %v", sc.Name, changed, sc.ChangesState)
		case receipt.Effect != sc.Effect:
			t.Errorf("%s: effect %q, want %q", sc.Name, receipt.Effect, sc.Effect)
		case len(sc.Response) > 0 && !sc.Matches(rec.Body.Bytes()):
			t.Errorf("%s: response %s, want %s", sc.Name, rec.Body, sc.Response)
		case rec.Header().Get("X-Service") != s.name:
			t.Errorf("%s: served by %q", sc.Name, rec.Header().Get("X-Service"))
		}
	}
}

// Without a forwarded identity, or with roles that do not cover every
// customer, an order belongs to nobody the caller can act for.
func TestOrderOwnership(t *testing.T) {
	cases := []struct {
		name, method, path, body, subject, roles string
		status                                   int
	}{
		{"no identity reads an order", http.MethodGet, "/orders/ORD-1001", "", "", "", http.StatusNotFound},
		{"owner reads own order", http.MethodGet, "/orders/ORD-1001", "", "cust-001", "CUSTOMER", http.StatusOK},
		{"customer reads another's order", http.MethodGet, "/orders/ORD-1002", "", "cust-001", "CUSTOMER", http.StatusNotFound},
		{"staff reads any order", http.MethodGet, "/orders/ORD-1002", "", "staff-01", "STAFF", http.StatusOK},
		{"manager reads any order", http.MethodGet, "/orders/ORD-1002", "", "lead-01", "MANAGER", http.StatusOK},
		{"role name inside another role", http.MethodGet, "/orders/ORD-1002", "", "cust-001", "CUSTOMER,NOTSTAFF", http.StatusNotFound},
		{"no identity creates an order", http.MethodPost, "/orders", `{"customer":"cust-001","item":"ITM-001","quantity":1}`, "", "", http.StatusForbidden},
		{"customer creates for another", http.MethodPost, "/orders", `{"customer":"cust-002","item":"ITM-001","quantity":1}`, "cust-001", "CUSTOMER", http.StatusForbidden},
	}
	for _, tc := range cases {
		s := service(t, "orders")
		before := s.state().SHA256
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		if tc.subject != "" {
			req.Header.Set("X-Gateway-Subject", tc.subject)
			req.Header.Set("X-Gateway-Roles", tc.roles)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Errorf("%s: status %d, want %d (%s)", tc.name, rec.Code, tc.status, rec.Body)
		}
		if rec.Code != http.StatusOK && s.state().SHA256 != before {
			t.Errorf("%s: refused request changed state", tc.name)
		}
	}
}

func TestControlRequiresSecret(t *testing.T) {
	secret := []byte(strings.Repeat("s", minSecretBytes))
	s := service(t, "orders")
	control := httptest.NewServer(s.Control(secret))
	defer control.Close()

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("orders request: status %d", rec.Code)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	for i, token := range []string{"", "wrong", string(secret) + "x"} {
		req, err := http.NewRequest(http.MethodPost, control.URL+ResetPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("reset with token %d: %d", i, resp.StatusCode)
		}
		if resp.Header.Get("X-Service") != "orders" {
			t.Error("control refusal has no service identity")
		}
	}
	if len(s.receipts) != 1 {
		t.Fatal("an unauthenticated reset cleared the receipts")
	}

	req, err := http.NewRequest(http.MethodPost, control.URL+ResetPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+string(secret))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || len(s.receipts) != 0 {
		t.Fatalf("authorised reset: %d %s", resp.StatusCode, body)
	}
}

func TestMatchPattern(t *testing.T) {
	cases := []struct {
		pattern, path, id string
		ok                bool
	}{
		{"/orders", "/orders", "", true},
		{"/orders", "/orders/", "", false},
		{"/orders/{id}", "/orders/ORD-1", "ORD-1", true},
		{"/orders/{id}", "/orders/", "", false},
		{"/orders/{id}", "/orders/a/b", "", false},
		{"/orders/{id}", "/Orders/a", "", false},
	}
	for _, c := range cases {
		id, ok := matchPattern(c.pattern, c.path)
		if id != c.id || ok != c.ok {
			t.Errorf("%s ~ %s: %q %v, want %q %v", c.pattern, c.path, id, ok, c.id, c.ok)
		}
	}
}

func TestScenarioMatches(t *testing.T) {
	t.Parallel()
	sc := Scenario{Response: []byte(`{"n":9007199254740993,"s":"x"}`)}
	for body, want := range map[string]bool{
		`{ "s":"x", "n":9007199254740993 }`:     true,
		`{"n":9007199254740992,"s":"x"}`:        false, // equal as float64
		`{"n":9007199254740993,"s":"x"} {}`:     false,
		`{"n":9007199254740993,"s":"x"}garbage`: false,
		`{"n":9007199254740993`:                 false,
	} {
		if got := sc.Matches([]byte(body)); got != want {
			t.Errorf("Matches(%s) = %v, want %v", body, got, want)
		}
	}
}

// service returns a fresh fixture, failing the test if it cannot be built.
func service(t *testing.T, name string) *Service {
	t.Helper()
	s, err := New(name)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
