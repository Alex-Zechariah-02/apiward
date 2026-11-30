// HTTP/2 request bodies: the streams of one connection read their bodies one
// at a time, so a connection buffers at most one body, as over HTTP/1.1.

package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// serveHTTP2 serves h over TLS with HTTP/2 and the gateway's server limits,
// and returns its address and a client that multiplexes on one connection.
func serveHTTP2(t *testing.T, h http.Handler) (string, *http.Client) {
	t.Helper()
	server := httptest.NewUnstartedServer(h)
	ServerSettings{MaxHeaderBytes: 1 << 20, HTTP2: true}.Apply(server.Config)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, server.Client()
}

// upload posts body with the declared length and sends the status, or 0
// when no answer came, to the returned channel.
func upload(t *testing.T, client *http.Client, url string, body io.Reader, length int64) <-chan int {
	done := make(chan int, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, url+"/a/item", body)
		if err != nil {
			done <- 0
			return
		}
		req.ContentLength = length
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Error(err)
			done <- 0
			return
		}
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Errorf("served over %s, want HTTP/2", resp.Proto)
		}
		done <- resp.StatusCode
	}()
	return done
}

// bodyRead wraps a request body: its first Read sends once on read.
type bodyRead struct {
	io.ReadCloser
	once sync.Once
	read chan<- struct{}
}

func (b *bodyRead) Read(p []byte) (int, error) {
	b.once.Do(func() {
		b.read <- struct{}{}
	})
	return b.ReadCloser.Read(p)
}

// recordReads serves h with each request body wrapped in a bodyRead, so a
// request body's first read lands a token on read.
func recordReads(h http.Handler, read chan<- struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = &bodyRead{ReadCloser: r.Body, read: read}
		h.ServeHTTP(w, r)
	})
}

func TestHTTP2BodiesTakeTurns(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	_, h, _ := serveEnforcement(e, e.Policy(e.A, true), pipeline.Limits{})
	reads := make(chan struct{}, 4)
	url, client := serveHTTP2(t, recordReads(h, reads))
	reader, writer := io.Pipe()
	defer writer.Close()
	slow := upload(t, client, url, reader, 2)
	if _, err := writer.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	// bufferBody holds the connection's turn from before the first Read to
	// after the last, so a body being read means its upload holds the turn
	// and a second body's read can only follow the first body's completion.
	select {
	case <-reads:
	case status := <-slow:
		t.Fatalf("the slow upload was answered with %d before its body was read", status)
	}
	quick := upload(t, client, url, strings.NewReader("{}"), 2)
	select {
	case <-reads:
		t.Fatal("a second body on the connection was read while the first was arriving")
	case status := <-quick:
		t.Fatalf("the second upload was answered with %d while the first body was still arriving", status)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := writer.Write([]byte("}")); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if status := <-slow; status != http.StatusOK {
		t.Fatalf("the slow upload was answered with %d, want %d", status, http.StatusOK)
	}
	if status := <-quick; status != http.StatusOK {
		t.Fatalf("the waiting upload was answered with %d, want %d", status, http.StatusOK)
	}
}
