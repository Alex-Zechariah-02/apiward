// The Admin API server: its state, authentication, the Host check and health.

package admin

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

const (
	// maxAdminBody holds every request body except a whole policy: they are
	// a few named fields, the largest a temporary rule with its reason.
	maxAdminBody = 4 << 10
	// policyFactor bounds a body carrying a policy at this many times the
	// policy limit: a pretty-printed policy at the limit, with one permit
	// per line, takes up to about twice it, and the envelope little more.
	policyFactor = 4
	// answerRoom is the part of the admin write limit kept for writing the
	// answer after work that outlasts its client.
	answerRoom = 2 * time.Second
	// A default page fills one Dashboard table; a client may ask for twice
	// that. Pages keep each read and answer small however long a list grows.
	defaultPageSize = 50
	maxPageSize     = 100
	sessionCookie   = "__Host-gateway-admin"
	csrfHeader      = "X-CSRF-Token"
	// An Idempotency-Key of 16 characters from its 64-letter alphabet holds
	// 96 random bits; 64 bounds the transition ID it becomes part of.
	minKeyLength = 16
	maxKeyLength = 64
)

// caller is the authenticated administrator of one admin request.
type caller struct {
	admin   store.Administrator
	session session.Session
	token   string
}

type adminHandler func(w http.ResponseWriter, r *http.Request, who caller)

// Server is the Admin API: routing, authentication, the Host, Origin and
// CSRF checks, the login throttle, password hashing and every handler. It
// changes state only through the controller's exported operations and reads
// the database only through store.Reads.
type Server struct {
	control      *controller.Controller
	config       controller.Config
	store        store.Reads
	audit        *audit.AuditLog
	observations *monitor.Observations
	// confirmedSize is the confirmed document's size for the limits view.
	confirmedSize atomic.Pointer[revisionSize]
	limiter       *pipeline.Limiter
	sessions      *session.Table
	throttle      *throttle
	hashing       chan struct{} // bounds concurrent password hashing
	scans         chan struct{} // bounds concurrent security log scans
	previews      chan struct{} // holds the one impact preview in progress
	recordings    chan struct{} // holds the one CPU profile or trace in progress
	ui            http.Handler  // the dashboard files; nil when none are configured
	serving       Serving
	jwks          func() []byte // returns the identity assertion's public key set; nil when none is signed
	logger        *slog.Logger
	modules       *module.Registry
	build         buildInfo
}

// Serving says who serves the data plane, and how.
type Serving int

const (
	// ServesTLS: the gateway serves the data plane itself over TLS.
	ServesTLS Serving = iota
	// ServesPlain: the gateway serves it over plain HTTP, so the advice
	// warns of the plain transport.
	ServesPlain
	// HostServes: a host program serves it (library mode), so the advice
	// says the gateway cannot confirm its transport.
	HostServes
)

// Deps is what the Admin API serves: an opened controller, the modules listed
// in its build information (nil: the default registry), the data plane's rate
// counters (for the limits view), the dashboard files (nil: none), how the
// data plane is served and the logger. JWKS is the public key set of the
// identity assertion (nil: none signed).
type Deps struct {
	Control *controller.Controller
	Modules *module.Registry
	Limiter *pipeline.Limiter
	UI      http.Handler
	Serving Serving
	Logger  *slog.Logger
	JWKS    func() []byte
}

func New(d Deps) *Server {
	c := d.Control
	var info buildInfo
	if d.Modules != nil {
		info = currentBuild(d.Modules)
	} else {
		info = runningBuild()
	}
	return &Server{
		control: c, config: c.Settings(), store: c.Reads(), audit: c.Audit(),
		observations: c.Observations(), limiter: d.Limiter, sessions: c.Sessions(),
		throttle: newThrottle(), hashing: make(chan struct{}, maxHashing), scans: make(chan struct{}, maxLogScans), previews: make(chan struct{}, 1), recordings: make(chan struct{}, 1), ui: d.UI, serving: d.Serving,
		jwks: d.JWKS, logger: d.Logger, modules: d.Modules, build: info,
	}
}

// registered runs next as a producer of audit records from before its first step
// until after its last. Once a stop has closed the registration, a request is
// refused before any step: nothing is recorded or changed.
func (s *Server) registered(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.audit.Register() {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			adminError(w, http.StatusServiceUnavailable, "unavailable", "")
			return
		}
		defer s.audit.Release()
		next.ServeHTTP(w, r)
	})
}

// checkHost refuses any request whose Host is not exactly the admin listener
// address, so a name that resolves to loopback cannot be used to reach the
// API from another site's pages (DNS rebinding).
func (s *Server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if r.Host != s.config.AdminListen {
			s.refuse(w, r, http.StatusBadRequest, "bad_request", "bad_host", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// outlast returns the context of work for the request of ctx that goes on when
// its client leaves. It ends answerRoom before the listener's write limit, so
// work that used its whole bound can still be answered.
func outlast(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), controller.AdminWriteTimeout-answerRoom)
}

// detachWrites keeps a state-changing request running when its client
// disconnects: a change is committed in steps, and stopping between them
// would leave its outcome unrecorded. It still ends at the admin listener's
// write limit, which no answer can outlast, so a stalled database call cannot
// hold the controller for good; the controller's audit records keep their
// own wait. Reads keep their cancellation, so a closed event stream ends.
func detachWrites(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unsafeMethod(r.Method) {
			ctx, cancel := outlast(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin requires the Origin header of a state-changing request to name
// the admin listener itself. A request without one is refused: a browser
// always sends it on such requests, and other clients can.
func (s *Server) sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	return len(origins) == 1 && origins[0] == "http://"+s.config.AdminListen
}

// foreign reports whether a browser says that another site sent r. A page on
// another port of this host is one, and the session cookie goes along with it.
func foreign(r *http.Request) bool {
	site := r.Header.Get("Sec-Fetch-Site")
	return site != "" && site != "same-origin" && site != "none"
}

func unsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// authenticate resolves the session cookie to a live session and re-reads the
// administrator, so a quarantined administrator or a replaced credential loses
// access at once.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (caller, bool) {
	var reason string
	var who caller
	if cookie, err := r.Cookie(sessionCookie); err != nil {
		reason = session.NoSession
	} else {
		who.token = cookie.Value
		who.session, reason = s.sessions.Lookup(cookie.Value, time.Now())
	}
	if reason == "" {
		admin, found, err := s.store.Administrator(r.Context(), who.session.Admin)
		if err != nil {
			s.fail(w, r, nil, "unavailable", monitor.FailStore, err)
			return caller{}, false
		}
		who.admin = admin
		if !found || admin.Status != store.AdminActive || admin.Credential != who.session.Credential {
			s.sessions.Revoke(who.token, time.Now())
			reason = string(session.Changed)
		}
	}
	if reason != "" {
		s.refuse(w, r, http.StatusUnauthorized, "unauthenticated", reason, nil)
		return caller{}, false
	}
	return who, true
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	state := s.control.State()
	if state != store.ModeNormal && state != store.ModeBootstrap && state != store.ModeRecovery {
		state = "unavailable"
	}
	// A health check that reads only the status code sees an unavailable
	// gateway, which refuses every request, as not ready.
	status := http.StatusOK
	if state == "unavailable" {
		status = http.StatusServiceUnavailable
	}
	WriteJSON(w, status, map[string]string{"state": state})
}

// policyBody bounds a request body that carries a whole policy.
func (s *Server) policyBody() int64 {
	return int64(s.config.Limits.PolicyBytes) * policyFactor
}
