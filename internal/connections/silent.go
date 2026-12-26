// Serving with a prompt stop. http.Server.Shutdown waits more than 5 s for a
// new connection to send its first request. A stopping server has no use for
// that request: over HTTP/1.1 it closes the connection without an answer, and
// over HTTP/2 the handler gets the request and the gateway refuses it as
// stopping. So a client's spare connection, a browser's preconnect or a TCP
// health check would use up the shutdown grace.

package connections

import (
	"log/slog"
	"net"
	"net/http"
	"sync"
)

// silent holds a server's connections that have sent no whole request header,
// or over HTTP/2 no preface. Once ended, it closes each new one at once.
type silent struct {
	mu    sync.Mutex
	ended bool
	conns map[net.Conn]struct{}
}

// Serve is server.Serve(l), except that server.Shutdown closes the silent
// connections at once. Requests in progress still finish. It sets
// server.ConnState.
func Serve(server *http.Server, l net.Listener) error {
	s := &silent{conns: map[net.Conn]struct{}{}}
	server.ConnState = s.note
	server.RegisterOnShutdown(s.end)
	return server.Serve(l)
}

// note is the server's ConnState hook.
func (s *silent) note(conn net.Conn, state http.ConnState) {
	s.mu.Lock()
	ended := s.ended
	if state == http.StateNew && !ended {
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
	s.mu.Unlock()
	if state == http.StateNew && ended {
		drop(conn)
	}
}

// end closes every silent connection. The server is shutting down by now, so
// none of them would be served: a late request would get no answer over
// HTTP/1.1 and a refusal over HTTP/2.
func (s *silent) end() {
	s.mu.Lock()
	conns := s.conns
	s.conns, s.ended = nil, true
	s.mu.Unlock()
	for conn := range conns {
		drop(conn)
	}
}

// drop closes an unused connection. Nothing was sent that a failed close could lose.
func drop(conn net.Conn) {
	if err := conn.Close(); err != nil {
		slog.Debug("unused connection closed with an error", "error", err)
	}
}
