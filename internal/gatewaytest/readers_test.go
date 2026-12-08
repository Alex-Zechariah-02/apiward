// The harness readers never hand a test a body cut short: the data-plane and
// fixture readers fail the test, and the admin and raw-exchange readers,
// which report a transport failure as status 0, report it so. Each case runs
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
		(&FixtureProcess{T: t, Name: "cut", Control: addr}).Call(http.MethodGet, "/receipts", "")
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
	}
}

func TestReadersRefuseACutBody(t *testing.T) {
	if name := os.Getenv(cutCase); name != "" {
		cutChild(t, name)
		return
	}
	for _, tc := range []struct {
		name  string
		fails bool
	}{{"exchange", true}, {"raw", true}, {"fixture", true}, {"fixture-request", true}, {"admin", false}, {"raw-exchange", false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			child := exec.Command(os.Args[0], "-test.run=^TestReadersRefuseACutBody$", "-test.count=1")
			child.Env = append(os.Environ(), cutCase+"="+tc.name)
			out, err := child.CombinedOutput()
			if failed := err != nil; failed != tc.fails {
				t.Fatalf("child failed %v, want %v:\n%s", failed, tc.fails, out)
			}
			want := "unexpected EOF"
			if tc.name == "fixture-request" {
				want = "invalid URL escape"
			}
			if tc.fails && (!strings.Contains(string(out), want) || strings.Contains(string(out), "panic:")) {
				t.Fatalf("child failed without naming %q:\n%s", want, out)
			}
		})
	}
}
