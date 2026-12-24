// The harness readers never hand a test a body cut short: the data-plane and
// fixture readers fail the test, and the admin and raw-exchange readers,
// which report a transport failure as status 0, report it so. The senders
// refuse a header name without a value and an unknown framing. Each case runs
// in a child test process, since a reader that fails the test ends it.

package gatewaytest

import (
	"bufio"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"

	fixture "github.com/Alex-Zechariah-02/apiward/internal/testfixture"
)

const cutCase = "GATEWAYTEST_CUT_BODY"

// cutServer answers every request with a body shorter than its declared
// length, then closes the connection.
func cutServer(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
				if _, err := conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Type: application/json\r\n\r\n{\"a\"")); err != nil {
					t.Errorf("write cut response: %v", err)
				}
			}
			conn.Close()
		}
	}()
	return listener.Addr().String()
}

// cutChild runs one reader against a cut body; the zero-status readers fail
// the child unless they report status 0.
func cutChild(t *testing.T, name string) {
	addr := cutServer(t)
	e := &Env{T: t, DataAddr: addr, Admin: addr}
	switch name {
	case "exchange":
		e.Get("/")
	case "raw":
		e.RawResponse("GET / HTTP/1.1\r\nHost: gateway\r\n\r\n")
	case "fixture":
		(&FixtureProcess{T: t, Name: "cut", Control: addr}).Call(http.MethodGet, fixture.ReceiptsPath, "")
	case "fixture-request":
		(&FixtureProcess{T: t, Name: "cut", Control: addr}).Call(http.MethodGet, "/%zz", "")
	case "admin":
		if code, body, _ := e.AdminSend(http.MethodGet, "/admin/status", ""); code != 0 {
			t.Fatalf("a cut admin body answered %d %q", code, body)
		}
	case "raw-exchange":
		if code, body := e.RawExchange("GET / HTTP/1.1\r\nHost: gateway\r\n\r\n", false); code != 0 {
			t.Fatalf("a cut raw body answered %d %q", code, body)
		}
	case "raw-head":
		// The answer to HEAD ends at its head, whatever length it declares.
		if code, body := e.RawExchange("HEAD / HTTP/1.1\r\nHost: gateway\r\n\r\n", false); code != http.StatusOK || body != "" {
			t.Fatalf("HEAD answered %d %q", code, body)
		}
	case "exchange-header":
		e.Get("/", "Authorization")
	case "admin-header":
		e.AdminSend(http.MethodGet, "/admin/status", "", "Origin")
	case "body-header":
		e.SendBody("declared", "/", "{}", "Authorization")
	case "framing":
		e.SendBody("Declared", "/", "{}")
	}
}

func TestReadersRefuseACutBody(t *testing.T) {
	if name := os.Getenv(cutCase); name != "" {
		cutChild(t, name)
		return
	}
	const cut, unpaired = "unexpected EOF", "not name/value pairs"
	// want is what the child's failure names; empty when the child passes.
	for _, tc := range []struct{ name, want string }{
		{"exchange", cut}, {"raw", cut}, {"fixture", cut}, {"fixture-request", "invalid URL escape"},
		{"admin", ""}, {"raw-exchange", ""}, {"raw-head", ""},
		{"exchange-header", unpaired}, {"admin-header", unpaired}, {"body-header", unpaired}, {"framing", `"Declared"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			child := exec.Command(os.Args[0], "-test.run=^TestReadersRefuseACutBody$", "-test.count=1")
			child.Env = append(os.Environ(), cutCase+"="+tc.name)
			out, err := child.CombinedOutput()
			if failed := err != nil; failed != (tc.want != "") {
				t.Fatalf("child failed %v, want %v:\n%s", failed, tc.want != "", out)
			}
			if tc.want != "" && (!strings.Contains(string(out), tc.want) || strings.Contains(string(out), "panic:")) {
				t.Fatalf("child failed without naming %q:\n%s", tc.want, out)
			}
		})
	}
}
