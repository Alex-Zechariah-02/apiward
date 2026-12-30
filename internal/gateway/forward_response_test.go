// Forwarded responses.

package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// Responses pass through as the upstream sent them, without the upstream's
// hop-by-hop fields: status, headers and exact body bytes, informational
// responses, redirects (never followed), trailers, streamed parts as they
// arrive, and encoded bodies (never decoded). An upstream that switches
// protocols is not followed into a tunnel.
func TestNativeForwardingResponses(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	serveNative(e, e.Policy(e.A, false), forwardTimeouts)

	t.Run("status, headers and bytes", func(t *testing.T) {
		binary := make([]byte, 512)
		for i := range binary {
			binary[i] = byte(i)
		}
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Upstream", "kept")
			w.Header().Set("Content-Length", fmt.Sprint(len(binary)))
			w.WriteHeader(http.StatusAccepted)
			if _, err := w.Write(binary); err != nil {
				t.Errorf("writing the binary response: %v", err)
				return
			}
		})
		resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
		if resp.StatusCode != http.StatusAccepted || body != string(binary) || resp.ContentLength != int64(len(binary)) || resp.Header.Get("X-Upstream") != "kept" {
			t.Fatalf("response %d, %d bytes (intact %v), headers %v", resp.StatusCode, len(body), body == string(binary), resp.Header)
		}
	})

	t.Run("informational then final", func(t *testing.T) {
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.Header().Set("X-Request-Id", "upstream")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusOK)
			if _, err := io.WriteString(w, "final"); err != nil {
				t.Errorf("writing the final response: %v", err)
				return
			}
		})
		// One reader for both: a 1xx response has no body, so bytes of the
		// final response read with it would be lost to a second reader.
		conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(conn)
		resp, err := http.ReadResponse(reader, nil)
		if err != nil || resp.StatusCode != http.StatusEarlyHints || resp.Header.Get("Link") == "" {
			t.Fatalf("first response %v: %v", resp, err)
		}
		final, err := http.ReadResponse(reader, nil)
		if err != nil || final.StatusCode != http.StatusOK {
			t.Fatalf("final response %v: %v", final, err)
		}
		body, err := io.ReadAll(final.Body)
		if err != nil || string(body) != "final" {
			t.Fatalf("final body %q: %v", body, err)
		}
		first, last := resp.Header.Values("X-Request-Id"), final.Header.Values("X-Request-Id")
		if len(first) != 1 || first[0] == "upstream" || !slices.Equal(first, last) {
			t.Fatalf("request IDs %q then %q, want the gateway's one ID on both", first, last)
		}
	})

	t.Run("redirect not followed", func(t *testing.T) {
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+e.C.Addr+"/a/x", http.StatusFound)
		})
		resp, _ := e.RawResponse("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://"+e.C.Addr+"/a/x" || e.C.Count() != 0 {
			t.Fatalf("redirect: %d, Location %q, receipts at C %d", resp.StatusCode, resp.Header.Get("Location"), e.C.Count())
		}
		// The harness client shows the gateway's answer too, not the page it points to.
		if code, _ := e.Get("/a/x"); code != http.StatusFound || e.C.Count() != 0 {
			t.Fatalf("test client: %d, receipts at C %d", code, e.C.Count())
		}
	})

	t.Run("trailers", func(t *testing.T) {
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Trailer", "X-Checksum")
			if _, err := io.WriteString(w, "body"); err != nil {
				t.Errorf("writing the body: %v", err)
				return
			}
			w.Header().Set("X-Checksum", "c0ffee")
		})
		resp, body := e.Exchange(http.MethodGet, "/a/x", "", "")
		if resp.StatusCode != http.StatusOK || body != "body" || resp.Trailer.Get("X-Checksum") != "c0ffee" {
			t.Fatalf("response %d %q, trailers %v", resp.StatusCode, body, resp.Trailer)
		}
	})

	// An upstream that repeats what it received would hand the client the
	// gateway's assertion, or speak in the gateway's name.
	t.Run("fields of the gateway", func(t *testing.T) {
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			for _, status := range []int{http.StatusEarlyHints, http.StatusOK} {
				w.Header().Set("X-Gateway-Assertion", r.Header.Get("X-Gateway-Assertion"))
				w.Header().Set("X-Upstream", "kept")
				w.Header().Set("Trailer", "X-Gateway-Roles, X-Checksum")
				w.WriteHeader(status)
			}
			if _, err := io.WriteString(w, "body"); err != nil {
				t.Errorf("writing the body: %v", err)
				return
			}
			w.Header().Set("X-Gateway-Roles", "ADMIN")
			w.Header().Set("X-Checksum", "c0ffee")
			w.Header().Set(http.TrailerPrefix+"X-Gateway-Subject", "root")
		})
		conn, err := net.DialTimeout("tcp", e.DataAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		answer, err := io.ReadAll(conn)
		if err != nil {
			t.Fatal(err)
		}
		if named := regexp.MustCompile(`(?im)^x-gateway-[\w-]+:.*$`).FindAllString(string(answer), -1); named != nil {
			t.Errorf("the client received %q", named)
		}
		if strings.Count(string(answer), "X-Upstream: kept\r\n") != 2 || !strings.Contains(string(answer), "X-Checksum: c0ffee\r\n") {
			t.Errorf("fields of the upstream are missing: %q", answer)
		}
	})

	t.Run("streamed as it arrives", func(t *testing.T) {
		next := make(chan struct{})
		late := make(chan struct{})
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.WriteString(w, "first\n"); err != nil {
				t.Errorf("writing the first part: %v", err)
				return
			}
			flusher, ok := w.(http.Flusher)
			if !ok {
				t.Error("the response writer cannot flush")
				return
			}
			flusher.Flush()
			select {
			case <-next:
			case <-time.After(10 * time.Second):
				close(late)
			}
			if _, err := io.WriteString(w, "second\n"); err != nil {
				t.Errorf("writing the second part: %v", err)
				return
			}
		})
		resp, _ := e.OpenResponse("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")
		reader := bufio.NewReader(resp.Body)
		if line, err := reader.ReadString('\n'); err != nil || line != "first\n" {
			t.Fatalf("first part: %q %v", line, err)
		}
		close(next)
		if rest, err := io.ReadAll(reader); err != nil || string(rest) != "second\n" {
			t.Fatalf("second part: %q %v", rest, err)
		}
		select {
		case <-late:
			t.Fatal("the first part did not reach the client before the upstream timed out")
		default:
		}
	})

	t.Run("encoded body not decoded", func(t *testing.T) {
		var compressed bytes.Buffer
		zw := gzip.NewWriter(&compressed)
		if _, err := io.WriteString(zw, strings.Repeat("payload ", 64)); err != nil {
			t.Fatal(err)
		}
		zw.Close()
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Accept-Encoding") != "gzip" {
				w.WriteHeader(http.StatusNotAcceptable)
				return
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", fmt.Sprint(compressed.Len()))
			if _, err := w.Write(compressed.Bytes()); err != nil {
				t.Errorf("writing the compressed response: %v", err)
				return
			}
		})
		resp, body := e.RawResponse("GET /a/x HTTP/1.1\r\nHost: gw\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n")
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "gzip" || body != compressed.String() ||
			resp.ContentLength != int64(compressed.Len()) {
			t.Fatalf("response %d, Content-Encoding %q, %d bytes (identical %v)", resp.StatusCode, resp.Header.Get("Content-Encoding"), len(body), body == compressed.String())
		}
	})

	t.Run("protocol switch refused", func(t *testing.T) {
		closed := make(chan struct{})
		e.A.Respond(func(w http.ResponseWriter, r *http.Request) {
			conn, buffered, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Errorf("hijacking the upstream connection for a protocol switch: %v", err)
				return
			}
			defer conn.Close()
			if _, err := buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
				t.Errorf("writing the protocol switch response: %v", err)
				return
			}
			buffered.Flush()
			if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Errorf("setting the read deadline: %v", err)
				return
			}
			if _, err := buffered.ReadByte(); errors.Is(err, io.EOF) {
				close(closed)
			}
		})
		resp, body := e.RawResponse("GET /a/x HTTP/1.1\r\nHost: gw\r\nConnection: close\r\n\r\n")
		_, id := gatewaytest.RequestID(resp, body)
		if resp.StatusCode != http.StatusBadGateway || !failedOutcome(outcomeOf(e, id), http.StatusBadGateway, "upstream_unavailable", "outcome_unknown") {
			t.Fatalf("upstream switching protocols: %d %s, outcome %v", resp.StatusCode, body, outcomeOf(e, id))
		}
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("the gateway kept the switched upstream connection open")
		}
	})
}
