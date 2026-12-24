// The Fetch demo stack a test owns: set up and started by the demo command,
// its administrator enrolled and its baseline confirmed, and the calls the
// stack scenarios make to its accounts, services and service controls.

package integration

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// The fields of the Fetch services' answers that the stack scenarios read; the
// services belong to the Fetch module, which the gateway never imports.
type (
	stackReceipt struct {
		Subject string `json:"subject"`
		Status  int    `json:"status"`
	}
	stackState struct {
		SHA256 string `json:"sha256"`
	}
	stackOrder struct {
		ID    string `json:"id"`
		Total int64  `json:"total_sen"`
	}
)

type fetchStack struct {
	t        *testing.T
	topology gatewaytest.DemoTopology
	e        *gatewaytest.Env
	dir      string
	offset   string // the file that moves the gateway's wall clock (setOffset)
	secret   []byte // the services' control secret
	password string // the enrolled administrator's
	root     gatewaytest.AdminSession
	baseline policy.Policy
	revision int64 // the confirmed baseline's
	input    io.WriteCloser
	exited   <-chan error
}

// startFetchStack sets up and starts the demo stack on its fixed ports, enrols
// root, establishes the deny-all genesis and confirms the baseline.
func startFetchStack(t *testing.T) *fetchStack {
	parent := t.TempDir()
	web := filepath.Join(parent, "web")
	for _, page := range []string{"admin", "demo"} {
		if err := os.MkdirAll(filepath.Join(web, page), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(web, page, "index.html"), []byte("owned stack test page"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(web, "demo", "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(web, "demo", "assets", "app.js"), []byte("// owned stack test script"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "state")
	install, code := gatewaytest.DemoCommand(t, "setup", "-dir", dir, "-web", web, "-gateway", gatewaytest.Binaries.Plain)
	if code != 0 {
		t.Fatal("Fetch setup failed")
	}
	s := &fetchStack{t: t, topology: gatewaytest.ReadTopology(t), dir: dir, password: testPassword(), offset: filepath.Join(parent, "wall-offset")}
	var output *gatewaytest.LogBuffer
	_, s.input, s.exited, output = gatewaytest.StartDemo(t, dir, web, gatewaytest.Binaries.Fault, "GATEWAY_WALL_OFFSET="+s.offset)
	e := &gatewaytest.Env{T: t, Dir: dir, Database: filepath.Join(dir, s.topology.Database), AuditLog: filepath.Join(dir, s.topology.Audit), Config: filepath.Join(dir, "gateway.json"), DataAddr: s.topology.Data, Admin: s.topology.Admin, Output: output}
	s.e = e
	if code, body := enrol(e, "root", gatewaytest.EnrolmentSecret(t, install), s.password); code != http.StatusCreated {
		t.Fatalf("enrol: %d %s", code, body)
	}
	s.root = e.MustLogin("root", s.password)
	s.baseline = s.loadPolicy("baseline.json")
	code, first, body := e.Stage(s.root, s.loadPolicy("deny-all.json"), `"r0"`, "fetch-stack-genesis")
	if code != http.StatusCreated {
		t.Fatalf("stage genesis: %d %s", code, body)
	}
	if code, _ := establish(e, s.root, "/admin/genesis", first.Candidate.ID, first.Candidate.Checksum); code != http.StatusOK {
		t.Fatalf("genesis: %d", code)
	}
	s.revision = confirmPolicy(e, s.root, s.baseline, 1, "fetch-stack-baseline").Revision
	if s.revision == 0 {
		t.Fatal("baseline was not confirmed")
	}
	secret, err := os.ReadFile(filepath.Join(dir, "service.secret"))
	if err != nil {
		t.Fatal(err)
	}
	s.secret = secret
	return s
}

// loadPolicy reads one of the policies setup wrote.
func (s *fetchStack) loadPolicy(name string) policy.Policy {
	s.t.Helper()
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		s.t.Fatal(err)
	}
	p, err := policy.DecodePolicy(data, policy.Limits{})
	if err != nil {
		s.t.Fatal(err)
	}
	return p
}

// call sends a request through the gateway with token (empty: none) and
// requires status want and a request ID.
func (s *fetchStack) call(method, path, body, token string, want int) (gatewaytest.Reply, string) {
	s.t.Helper()
	headers := []string{}
	if token != "" {
		headers = append(headers, "Authorization", "Bearer "+token)
	}
	response, reply := s.e.Exchange(method, path, "application/json", body, headers...)
	if response.StatusCode != want || response.Header.Get("X-Request-Id") == "" {
		s.t.Fatalf("%s %s: status %d, want %d (response withheld for credential safety)", method, path, response.StatusCode, want)
	}
	return response, reply
}

// login signs a demo account in through Fetch Accounts and returns its token.
func (s *fetchStack) login(email string) string {
	s.t.Helper()
	_, body := s.call("POST", "/accounts/login", string(gatewaytest.MustJSON(map[string]string{"email": email, "password": s.topology.Password})), "", http.StatusOK)
	var reply struct {
		Token string `json:"token"`
	}
	if json.Unmarshal([]byte(body), &reply) != nil || reply.Token == "" {
		s.t.Fatal("Accounts returned no token")
	}
	return reply.Token
}

// control reads path from the named service's control listener; the answer
// must name that service in its X-Service header.
func (s *fetchStack) control(name, path string) []byte {
	s.t.Helper()
	service, ok := s.topology.Service(name)
	if !ok {
		s.t.Fatalf("the topology lists no service %q", name)
	}
	request, err := http.NewRequest(http.MethodGet, "http://"+service.Control+path, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(s.secret)))
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		s.t.Fatal("service control failed")
	}
	if response.Header.Get("X-Service") != name {
		s.t.Fatalf("control of %s answered X-Service %q", name, response.Header.Get("X-Service"))
	}
	return data
}

// website loads a page, a client route and an asset through the gateway's
// public website operations, and sees an unlisted path and HEAD refused by
// the gateway itself.
func (s *fetchStack) website() {
	s.t.Helper()
	for target, want := range map[string]string{"/": "owned stack test page", "/store/MER-001?item=ITM-001": "owned stack test page", "/assets/app.js": "// owned stack test script"} {
		response, body := s.call("GET", target, "", "", http.StatusOK)
		if body != want || response.Header.Get("Content-Security-Policy") == "" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			s.t.Fatalf("website %s: %q %v", target, body, response.Header)
		}
	}
	if _, body := s.call("GET", "/unlisted", "", "", http.StatusNotFound); !strings.Contains(body, `"not_found"`) {
		s.t.Fatalf("an unlisted path was not refused by the gateway: %s", body)
	}
	s.call("HEAD", "/", "", "", http.StatusMethodNotAllowed)
}

func (s *fetchStack) receiptCount(name string) int {
	s.t.Helper()
	count, err := countReceipts(s.control(name, "/receipts"))
	if err != nil {
		s.t.Fatal(err)
	}
	return count
}

func countReceipts(data []byte) (int, error) {
	var view struct {
		Receipts *[]stackReceipt `json:"receipts"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		return 0, fmt.Errorf("invalid receipts: %w", err)
	}
	if view.Receipts == nil {
		return 0, errors.New("the receipt view lists no receipts field")
	}
	return len(*view.Receipts), nil
}

// refused proves a gateway refusal by the service's own receipts: the
// named service recorded nothing and the answer carries no X-Service.
func (s *fetchStack) refused(name, method, path, body, token string, want int) {
	s.t.Helper()
	count := s.receiptCount(name)
	response, _ := s.call(method, path, body, token, want)
	if s.receiptCount(name) != count || response.Header.Get("X-Service") != "" {
		s.t.Fatalf("%s %s reached the service", method, path)
	}
}

// A receipt view without its receipts field is an invalid observation, not an
// empty log: a renamed field must not read as "nothing reached the service".
func TestCountReceiptsRequiresTheField(t *testing.T) {
	t.Parallel()
	if _, err := countReceipts([]byte(`{}`)); err == nil {
		t.Fatal("a view without receipts was counted")
	}
	if n, err := countReceipts([]byte(`{"receipts":[]}`)); err != nil || n != 0 {
		t.Fatalf("empty receipts: %d, %v", n, err)
	}
}

// stop ends the stack and waits for it to exit, then checks that the gateway's
// records hold none of secrets nor the demo passwords and that no stack port is
// left open.
func (s *fetchStack) stop(secrets ...string) {
	s.t.Helper()
	s.input.Close()
	select {
	case err := <-s.exited:
		if err != nil {
			s.t.Fatalf("stack shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		s.t.Fatal("stack did not stop")
	}
	// The stack's gateway has stopped and written every record: scan now.
	assertAbsent(s.t, s.e, append(secrets, s.topology.Password, s.password)...)
	for _, address := range s.topology.Addresses() {
		if gatewaytest.Dialable(address) {
			s.t.Fatalf("stack leaked listener %s", address)
		}
	}
}
