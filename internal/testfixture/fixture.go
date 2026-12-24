// Test fixture service: types, construction, state and process entry.

package testfixture

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// The control listener's paths.
const (
	ReceiptsPath = "/receipts"
	StatePath    = "/state"
	ResetPath    = "/reset"
)

const (
	// maxBodyBytes: above every catalogue request body, so a larger one
	// is a test fault answered 413.
	maxBodyBytes = 8 << 10
	// maxReceipts: more than any test run sends to one fixture, while a
	// runaway client cannot grow the log without bound.
	maxReceipts = 10000
	// maxRecordedTarget: a recorded header or target is cut here, enough
	// for every test's value and bounding a receipt's size.
	maxRecordedTarget = 512
	// minSecretBytes: 256 bits, so the control secret cannot be guessed.
	minSecretBytes = 32
	// ReadyLine is the readiness notification written once both listeners are bound.
	ReadyLine = "fixture ready"

	// The gateway's header names, written out: the fixture imports none of its packages.
	subjectHeader    = "X-Gateway-Subject"
	rolesHeader      = "X-Gateway-Roles"
	generationHeader = "X-Gateway-Generation"
	serviceHeader    = "X-Service"
)

// Receipt is the fixture's own record of one request it received, written
// whether or not an operation matched.
type Receipt struct {
	Seq           int       `json:"seq"`
	Time          time.Time `json:"time"`
	RequestID     string    `json:"request_id"`
	Generation    string    `json:"generation"`
	Method        string    `json:"method"`
	Target        string    `json:"target"`
	Operation     string    `json:"operation"`
	Status        int       `json:"status"`
	Effect        string    `json:"effect,omitempty"`
	Authorization bool      `json:"authorization"`
	Subject       string    `json:"subject,omitempty"` // X-Gateway-Subject as received
	Roles         string    `json:"roles,omitempty"`   // X-Gateway-Roles as received
	BodyBytes     int       `json:"body_bytes"`
	BodySHA256    string    `json:"body_sha256,omitempty"`
}

// operation is one endpoint of a fixture API. Pattern segments written as
// "{id}" match exactly one non-empty path segment.
type operation struct {
	id      string
	method  string
	pattern string
	run     func(id string, r *http.Request, body []byte) result
}

// result is what an operation did: its response and a description of the
// state change it made, empty when it changed nothing.
type result struct {
	status int
	body   any
	effect string
}

// dataset is the synthetic state of one fixture.
type dataset interface {
	reset()
	snapshot() any
}

// Service is one running fixture API.
type Service struct {
	name       string
	version    string
	instance   string
	operations []operation
	data       dataset

	mu       sync.Mutex // guards data and receipts; operations run under it
	receipts []Receipt
}

func New(name string) (*Service, error) {
	// Eight random bytes, so each fixture process is told apart in receipts.
	instance := make([]byte, 8)
	rand.Read(instance)
	s := &Service{name: name, instance: hex.EncodeToString(instance)}
	switch name {
	case "orders":
		d := &orders{}
		s.data, s.operations, s.version = d, d.operations(), ordersVersion
	case "inventory":
		d := &inventory{}
		s.data, s.operations, s.version = d, d.operations(), inventoryVersion
	case "reports":
		d := &reports{}
		s.data, s.operations, s.version = d, d.operations(), reportsVersion
	default:
		return nil, fmt.Errorf("unknown fixture %q", name)
	}
	s.data.reset()
	return s, nil
}

// State is the control view of a fixture's data.
type State struct {
	Service  string          `json:"service"`
	Version  string          `json:"version"`
	Instance string          `json:"instance"`
	SHA256   string          `json:"sha256"`
	Data     json.RawMessage `json:"data"`
}

func (s *Service) state() State {
	data, err := json.Marshal(s.data.snapshot())
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(data)
	return State{
		Service:  s.name,
		Version:  s.version,
		Instance: s.instance,
		SHA256:   hex.EncodeToString(sum[:]),
		Data:     data,
	}
}

// Control returns the privileged handler for receipts, state and reset. It
// must be served only on a listener that the gateway's clients cannot reach.
func (s *Service) Control(secret []byte) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ReceiptsPath, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		receipts := append([]Receipt{}, s.receipts...)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"service": s.name, "instance": s.instance, "receipts": receipts})
	})
	mux.HandleFunc("GET "+StatePath, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		state := s.state()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, state)
	})
	mux.HandleFunc("POST "+ResetPath, func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.data.reset()
		s.receipts = nil
		state := s.state()
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, state)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(serviceHeader, s.name)
		token, found := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// A short or empty secret refuses every caller, also when the
		// handler was built without Run's check.
		if len(secret) < minSecretBytes || !found || subtle.ConstantTimeCompare([]byte(token), secret) != 1 {
			writeJSON(w, http.StatusUnauthorized, errorBody("unauthenticated"))
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Run serves the API and control listeners until ctx is cancelled. Both
// addresses must be literal loopback addresses, so neither is reachable from
// another host.
func Run(ctx context.Context, s *Service, listen, control string, secret []byte, ready func() error) (err error) {
	if len(secret) < minSecretBytes {
		return fmt.Errorf("control secret must be at least %d bytes", minSecretBytes)
	}
	listeners := make([]net.Listener, 0, 2)
	defer func() {
		for _, l := range listeners {
			if closeErr := l.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				err = errors.Join(err, closeErr)
			}
		}
	}()
	for _, address := range []string{listen, control} {
		addr, err := netip.ParseAddrPort(address)
		if err != nil || !addr.Addr().IsLoopback() {
			return fmt.Errorf("address %q must be a literal loopback address", address)
		}
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return err
		}
		listeners = append(listeners, listener)
	}
	if err := ready(); err != nil {
		return err
	}
	return serve(ctx, s, listeners[0], listeners[1], secret)
}

// serve runs the API on api and the control handler on control until ctx is
// cancelled. The caller owns the listeners; bound before the call, they can
// be dialled before serving starts.
func serve(ctx context.Context, s *Service, api, control net.Listener, secret []byte) error {
	servers := []*http.Server{
		{Addr: api.Addr().String(), Handler: s},
		{Addr: control.Addr().String(), Handler: s.Control(secret)},
	}
	listeners := []net.Listener{api, control}
	for _, server := range servers {
		// A client that dribbles headers is cut off before a request reaches the handler.
		server.ReadHeaderTimeout = 5 * time.Second
		// A client that stalls mid-body has its read cut off and is answered as too large.
		server.ReadTimeout = 10 * time.Second
		// A client that stops reading is cut off.
		server.WriteTimeout = 30 * time.Second
	}

	errs := make(chan error, len(servers))
	for i, server := range servers {
		go func() { errs <- server.Serve(listeners[i]) }()
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	// An open connection delays the stop no longer than this before it is closed.
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, server := range servers {
		if shutdownErr := server.Shutdown(shutdown); shutdownErr != nil {
			err = errors.Join(err, shutdownErr, server.Close())
		}
	}
	return err
}
