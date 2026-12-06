// The fixture's serving lifecycle: a request still active at the shutdown
// deadline is closed, and a client that stops reading holds no lock.

package testfixture

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunClosesActiveRequestAfterShutdownDeadline(t *testing.T) {
	listeners := make([]net.Listener, 2)
	for i := range listeners {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners[i] = listener
		t.Cleanup(func() { listener.Close() })
	}
	address := listeners[0].Addr().String()

	service, err := New("orders")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The declared body is never completed, so the real POST /orders stays in its body read.
	const request = "POST /orders HTTP/1.1\r\nHost: fixture\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n{\"customer\":"
	reading := make(chan struct{})
	stopped := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		stopped <- serve(ctx, service, &tap{Listener: listeners[0], reading: reading, request: len(request)}, listeners[1], make([]byte, minSecretBytes))
		close(finished)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-finished:
		case <-time.After(7 * time.Second):
			t.Error("fixture did not stop during cleanup")
		}
	})

	// Bound before serve ran, the listener answers a first dial at once.
	connection, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if _, err := io.WriteString(connection, request); err != nil {
		t.Fatal(err)
	}
	// The handler is now reading the body, so the shutdown must wait on this request.
	select {
	case <-reading:
	case <-time.After(5 * time.Second):
		t.Fatal("the held request never reached its body read")
	}
	cancel()
	// Exercise Run's real five-second grace period, then require forced cleanup
	// and an honest error rather than a still-live connection reported as stopped.
	select {
	case err := <-stopped:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("shutdown error = %v, want deadline exceeded", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("Run did not return after its shutdown deadline")
	}
	if err := connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err = connection.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("request produced a response instead of closing at the shutdown deadline")
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("Run returned with an active request connection still open")
	}
}

// A request whose answer cannot be written must not keep the service lock,
// or every later request stalls behind it until the write timeout.
func TestSlowReaderDoesNotHoldTheLock(t *testing.T) {
	s := service(t, "orders")
	stuck := &stuckWriter{header: http.Header{}, writing: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		s.ServeHTTP(stuck, httptest.NewRequest(http.MethodGet, "/orders", nil))
		close(done)
	}()
	<-stuck.writing

	rec := httptest.NewRecorder()
	answered := make(chan struct{})
	go func() {
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/orders", nil))
		close(answered)
	}()
	select {
	case <-answered:
		if rec.Code != http.StatusOK {
			t.Fatalf("queued request: status %d", rec.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a request stalled behind a client that stopped reading")
	}
	close(stuck.release)
	<-done
}

// stuckWriter stands in for a client that has stopped reading: the first
// Write closes writing, then blocks until release is closed.
type stuckWriter struct {
	header  http.Header
	writing chan struct{}
	release chan struct{}
	once    sync.Once
}

func (w *stuckWriter) Header() http.Header { return w.header }

func (w *stuckWriter) WriteHeader(int) {}

func (w *stuckWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.writing) })
	<-w.release
	return len(p), nil
}

// tap wraps a listener to signal when a Read starts on a connection that has
// already read the whole request written: only the handler's body read waits
// for more, and a request read after the shutdown began never reaches it.
type tap struct {
	net.Listener
	reading chan struct{}
	request int
	once    sync.Once
}

func (t *tap) Accept() (net.Conn, error) {
	conn, err := t.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tapped{Conn: conn, tap: t}, nil
}

// tapped counts the bytes its connection has read for tap.
type tapped struct {
	net.Conn
	tap  *tap
	read atomic.Int64
}

func (c *tapped) Read(p []byte) (int, error) {
	if c.read.Load() >= int64(c.tap.request) {
		c.tap.once.Do(func() { close(c.tap.reading) })
	}
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}
