// Controller configuration, state and construction.

package controller

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/monitor"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/module"
)

const (
	// maxTransitionID bounds a caller-chosen transition ID: it becomes a
	// store key, an audit field and the retry identity.
	maxTransitionID = 128
	// A provisional base must be confirmed within this many seconds of its
	// activation. A shorter period only brings the automatic rollback forward;
	// the upper bound limits how long an unconfirmed policy can serve.
	minConfirmSeconds = 1
	// MaxConfirmSeconds is the longest confirm period an activation may ask
	// for, in seconds.
	MaxConfirmSeconds = 24 * 60 * 60
	// stateStopping is the state of a controller whose stop has begun, and
	// stateStopped the state after Stop.
	stateStopping = "stopping"
	stateStopped  = "stopped"
	// Unavailable states set in more than one place; see retryable.
	stateStore      = "store_unavailable"
	stateReconcile  = "audit_reconcile_failed"
	stateClock      = "clock_regression"
	stateIncomplete = "transition_incomplete"
)

// Config is the controller's configuration. Zero limits take their defaults.
type Config struct {
	Database             string
	AuditLog             string
	AdminListen          string
	AdminIdleTimeout     time.Duration
	AdminSessionLifetime time.Duration
	// AdminSessions is how many sessions one administrator may hold; zero
	// takes session.DefaultPerAdmin.
	AdminSessions int
	AuditTimeout  time.Duration
	AuditMaxBytes int64
	AuditMaxFiles int
	// HistoryKeep is how many of the newest revisions the database keeps;
	// older history is pruned when a revision is committed. Zero takes
	// DefaultHistory.
	HistoryKeep int
	// AuditWhenFull is audit.FullEvict (the default) or audit.FullRefuse.
	AuditWhenFull string
	// AuditQueue is the audit queue's size; audit.QueueSize derives it.
	AuditQueue int
	// AuditSyncWindow is how long the audit writer gathers a batch with
	// siblings before its sync; 0 syncs each batch at once.
	AuditSyncWindow time.Duration
	// AuditAppend appends to the active audit file instead of zero-filling
	// it ahead of the writer on Linux (gateway.audit_prefill false).
	AuditAppend bool
	// AuditPrivacy is how the log records client addresses.
	AuditPrivacy audit.Privacy
	// AuditOutcomeWindow is the longest a request can live; after an
	// unclean stop the log marks admissions that recent without an outcome
	// as unknown. 0 skips that.
	AuditOutcomeWindow time.Duration
	// AuditSigner signs the audit chain's checkpoints; nil writes none.
	AuditSigner audit.Signer
	// AuditStorage is the archive, free-space and reserve settings; its
	// zero value runs no archiver.
	AuditStorage audit.Storage
	// IgnoredReads lists the Admin API paths whose successful authenticated
	// GET reads write no admin.read record (gateway.audit_ignore_reads): nil
	// takes DefaultIgnoredReads, empty records every read.
	IgnoredReads []string
	JWT          pipeline.TrustConfig
	// Limits are the capacity ceilings: policy size and counts, rate
	// counters, recent requests kept.
	Limits  policy.Limits
	Modules *module.Registry
	// Network holds the upstream network settings; nil means no public address or TLS profile.
	Network *forward.Network

	// Signer signs identity assertions and audit checkpoints; nil when unsigned.
	Signer *pipeline.Signer

	// ReloadKeys rereads the trust, upstream network and identity key settings
	// from the startup configuration, never from HTTP; nil refuses every key reload.
	ReloadKeys func() (pipeline.TrustConfig, *forward.Network, *pipeline.Signer, []string, error)
	// Reloaded is the gateway.reloaded record of the settings the last
	// successful ReloadKeys read; nil records none.
	Reloaded func() audit.Event
	// ReloadCertificate reads the data listener's certificate files again
	// on every key reload, whatever its result; it records its own failure.
	// nil when the data listener has no certificate.
	ReloadCertificate func()
	// DataCertificateExpiry returns the data listener leaf certificate's
	// NotAfter time, or false when the data listener has no TLS certificate.
	DataCertificateExpiry func() (time.Time, bool)
}

// Controller is the only component that changes the effective policy. It owns
// the database, compiles generations and publishes them by atomic pointer
// swap. Request handlers only read the current pointer.
//
// Prepare creates it, Open opens its deployment, Start serves its Admin API
// and Stop releases everything it owns. The application that calls them owns
// its lifecycle.
type Controller struct {
	config Config
	clock  *compile.Clock

	current atomic.Pointer[compile.Generation]

	// Trust and account containment are published independently of policy;
	// keys holds the trust material one request captures together.
	keys    atomic.Pointer[pipeline.KeySnapshot]
	blocked atomic.Pointer[store.BlockedAccounts]
	// addresses is the blocked address list and lookup; nil until read from the store.
	addresses atomic.Pointer[addressSnapshot]

	observations *monitor.Observations
	// failures counts changes the database could not complete (storeFailure).
	failures atomic.Int64

	// Administrator authentication state, in memory only.
	sessions *session.Table

	// mu serialises every mutation, including timer-driven ones, and the
	// lifecycle changes of Start and Stop: one order of changes is what keeps
	// the activation and override races decidable; AdminWriteTimeout bounds
	// a waiting admin request.
	mu sync.Mutex
	// state holds a string: a deployment mode, or the reason no authority
	// is served. Written under mu, read without it (see State).
	state     atomic.Value
	phase     phase // the lifecycle; see phase
	ownership *os.File
	store     *store.DB
	audit     *audit.AuditLog
	timer     *time.Timer
	admin     *http.Server
	logger    *slog.Logger

	// stopOnce runs the one stop of the controller, whose result is stopErr;
	// see Stop.
	stopOnce sync.Once
	stopErr  error

	// expiring is set while a request-triggered deadline check is pending, so
	// requests that see an expired generation start at most one.
	expiring atomic.Bool
	// expiryWG and adminWG own the expiry and admin workers; shutdown drains them.
	expiryWG, adminWG sync.WaitGroup

	// retry and retryWait schedule the next attempt to recover from a
	// transient failure (see recover.go); both are guarded by mu.
	retry     *time.Timer
	retryWait time.Duration

	generations generationRing

	// permitStop and permitWG own the once-a-minute permit-use persistence
	// worker started by Start and drained by shutdown.
	permitStop chan struct{}
	permitWG   sync.WaitGroup
}

// Prepare checks cfg and builds the controller, opening nothing; its errors
// are about the settings only.
func Prepare(cfg Config, logger *slog.Logger) (*Controller, error) {
	if logger == nil {
		return nil, errors.New("a logger is required")
	}
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	// Without valid trust material no token can be verified, so the gateway
	// refuses to start rather than run without authentication.
	verifier, err := pipeline.LoadVerifier(cfg.JWT)
	if err != nil {
		return nil, fmt.Errorf("jwt: %w", err)
	}
	if err := cfg.applyDefaults(); err != nil {
		return nil, err
	}
	if cfg.Network == nil {
		if cfg.Network, err = forward.LoadNetwork(false, nil, 0); err != nil {
			return nil, err
		}
	}
	c := &Controller{
		config:       cfg,
		clock:        compile.NewClock(),
		observations: monitor.New(cfg.Limits.Window, cfg.Limits.APIs),
		sessions:     session.New(cfg.AdminIdleTimeout, cfg.AdminSessionLifetime, cfg.AdminSessions),
		logger:       logger,
	}
	c.keys.Store(&pipeline.KeySnapshot{Verifier: verifier, Network: cfg.Network, Signer: cfg.Signer})
	return c, nil
}

// Open locks the deployment, opens the database and audit log, and publishes the policy.
// Start opens the listener. Open releases its resources on a store error, including
// store.ErrHeld when another process holds the deployment. No usable authority is not
// an error: the controller serves no protected request, and health and audit say why.
// Open refuses to publish once a stop has begun.
func (c *Controller) Open() error {
	// Open is the root of the controller's startup checks: the native and embedded entries hold no context to give.
	ctx := context.Background()
	if err := c.beginOpen(); err != nil {
		return err
	}
	cfg := c.config
	// The database's exclusive lock is taken before the audit log is opened,
	// so a second gateway for the same deployment stops here and never
	// becomes a second writer of its audit log.
	ownership, err := store.LockDeployment(cfg.Database)
	if err != nil {
		return c.abandonOpen(err)
	}
	st, err := store.OpenStore(ctx, cfg.Database)
	if err != nil && !errors.Is(err, store.ErrUnavailable) {
		return c.abandonOpen(errors.Join(err, ownership.Close()))
	}
	auditSigner := cfg.AuditSigner
	if auditSigner == nil && c.Signer() != nil {
		auditSigner = func(message []byte) (string, []byte, error) {
			return c.Signer().Checkpoint(message)
		}
	}
	log := audit.OpenAudit(cfg.AuditLog, audit.Settings{MaxBytes: cfg.AuditMaxBytes, MaxFiles: cfg.AuditMaxFiles, WhenFull: cfg.AuditWhenFull, Queue: cfg.AuditQueue, Window: cfg.AuditSyncWindow, Append: cfg.AuditAppend, Privacy: cfg.AuditPrivacy, OutcomeWindow: cfg.AuditOutcomeWindow, Signer: auditSigner, Storage: cfg.AuditStorage})

	c.mu.Lock()
	defer c.mu.Unlock()
	// A stop that began while the files were opened wins: nothing is
	// published. Its shutdown closes what Open opened, or Open closes it when
	// that shutdown has already run.
	if c.stopped() {
		if c.phase != phaseStopped {
			c.ownership, c.audit = ownership, log
			if err == nil {
				c.store = st
			}
			return ErrStopped
		}
		drain, cancel := context.WithTimeout(context.Background(), audit.AuditDrainWait)
		defer cancel()
		closed := []error{ErrStopped, log.Close(drain), ownership.Close()}
		if err == nil {
			closed = append(closed, st.Close())
		}
		return errors.Join(closed...)
	}
	c.ownership, c.audit = ownership, log
	c.phase = phaseOpen
	if err != nil {
		c.unavailable(stateStore, err.Error())
		return nil
	}
	c.store = st
	blocked, err := st.BlockedAccounts(ctx)
	if err != nil {
		c.unavailable(stateStore, "reading blocked accounts: "+err.Error())
		return nil
	}
	c.blocked.Store(&blocked)
	addresses, err := st.BlockedAddresses(ctx)
	if err != nil {
		c.unavailable(stateStore, "reading blocked addresses: "+err.Error())
		return nil
	}
	c.publishAddresses(addresses)
	if used, err := st.LoadPermitUse(ctx); err != nil {
		c.logger.Error("loading persisted permission use", "error", err)
	} else {
		snap := monitor.PermitSnapshot{Since: used.Since, Requests: used.Requests, Used: make(map[[2]string]time.Time, len(used.Used))}
		for _, r := range used.Used {
			snap.Used[[2]string{r.Role, r.Operation}] = r.LastUsed
		}
		c.observations.LoadPermitUse(snap, c.clock.Now())
	}
	c.reconcile(c.clock.Now())
	return nil
}
