// A stop with a connection that has sent nothing, and with one accepted at the
// same moment.

package connections

import (
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

// pipes is a listener in memory, so that a synctest bubble holds both ends.
type pipes struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (p pipes) Accept() (net.Conn, error) {
	select {
	case conn := <-p.conns:
		return conn, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}

// Close is called once: http.Server closes its listener once.
func (p pipes) Close() error {
	close(p.closed)
	return nil
}

func (p pipes) Addr() net.Addr { return &net.TCPAddr{} }

// Shutdown closes a connection that has sent nothing without any wait. The
// bubble's clock moves only when every goroutine waits, so it shows a wait of
// any length, on a host of any speed.
func TestShutdownClosesSilentConnection(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		listener := pipes{conns: make(chan net.Conn), closed: make(chan struct{})}
		server := &http.Server{ReadHeaderTimeout: time.Minute}
		served, stopped := make(chan error, 1), make(chan error, 1)
		go func() { served <- Serve(server, listener) }()
		conn, client := net.Pipe()
		listener.conns <- conn
		synctest.Wait()
		start := time.Now()
		go func() { stopped <- server.Shutdown(t.Context()) }()
		if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("the silent connection: %v, want its end", err)
		}
		if waited := time.Since(start); waited != 0 {
			t.Errorf("the silent connection was closed %v after the stop began, want at once", waited)
		}
		if err := <-stopped; err != nil {
			t.Errorf("shutdown: %v", err)
		}
		if err := <-served; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve: %v", err)
		}
	})
}

// A connection that the server reports only after the stop closed the silent
// ones is closed too: it would hold the stop as they did.
func TestLateConnectionIsClosed(t *testing.T) {
	t.Parallel()
	s := &silent{conns: map[net.Conn]struct{}{}}
	s.end()
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	if err := client.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	s.note(server, http.StateNew)
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("the late connection stayed open: %v", err)
	}
}
