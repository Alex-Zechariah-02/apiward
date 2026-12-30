// Controller configuration, state and construction.

package controller

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const (
	// maxTransitionID bounds a caller-chosen transition ID: it becomes a
	// store key, an audit field and the retry identity.
	maxTransitionID = 128
	// A provisional base must be confirmed within this many seconds of its
	// activation. A shorter period only brings the automatic rollback forward;
	// the upper bound limits how long an unconfirmed policy can serve.
	minConfirmSeconds = 1
	// MaxConfirmSeconds bounds the confirm period an activation may ask for, in seconds.
	MaxConfirmSeconds = 24 * 60 * 60
	// stateStopping is published when the stop begins, stateStopped after it.
	stateStopping = "stopping"
	stateStopped  = "stopped"
)

// Config is the controller's configuration. Zero limits take their defaults.
type Config struct {
	Database             string
	AuditLog             string
	AdminListen          string
	AdminIdleTimeout     time.Duration
	AdminSessionLifetime time.Duration
	// AdminSessions bounds an administrator's sessions; zero takes session.DefaultPerAdmin.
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
	// Profiling serves runtime profiles on the Admin API (gateway.admin_profiling).
	Profiling bool
	JWT       pipeline.TrustConfig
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
	ReloadKeys func() (Reload, error)
	// ReloadCertificate reads the data listener's certificate files again
	// on every key reload, whatever its result, and records the outcome in
	// the log it is given. nil when the data listener has no certificate.
	ReloadCertificate func(*audit.AuditLog)
	// DataCertificateExpiry returns the data listener leaf certificate's
	// NotAfter time, or false when the data listener has no TLS certificate.
	DataCertificateExpiry func() (time.Time, bool)
}

// served is the state and generation the controller publishes as one snapshot.
type served struct {
	state      string
	generation *compile.Generation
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

	served  atomic.Pointer[served]
	start   string
	changes atomic.Uint64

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

	gate gate // decides whether a stop has begun; also guards audit until Open returns

	// mu orders every mutation, timer and lifecycle change: one order keeps the
	// activation and override races decidable. AdminWriteTimeout bounds waiting.
	// The stop waits for it only once every producer has returned.
	mu        sync.Mutex
	phase     phase // the lifecycle; see phase
	ownership *os.File
	store     *store.DB
	audit     *audit.AuditLog
	deadline  deadline
	logger    *slog.Logger

	stop *sequence // the one stop of the controller; see Stop

	// expiryWG and adminWG own the expiry and admin workers; shutdown waits for them.
	expiryWG, adminWG sync.WaitGroup

	// retry and retryWait schedule the next attempt to recover from a
	// transient failure (see recover.go); both are guarded by mu.
	retry     *time.Timer
	retryWait time.Duration

	generations generationRing

	// pending holds, for each transition with a record that this process still
	// has to write or settle, a Mark of the log that every such record follows;
	// guarded by mu.
	pending map[string]time.Time

	// permitWG owns the once-a-minute permit-use persistence worker started by
	// Start; the stop ends it and waits for it.
	permitWG sync.WaitGroup
	// useLoaded is set once the stored permission use was read: a save
	// replaces the stored rows, so none happens before.
	useLoaded atomic.Bool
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
		start:        rand.Text(),
		pending:      map[string]time.Time{},
		clock:        compile.NewClock(),
		observations: monitor.New(time.Now(), cfg.Limits.Window, cfg.Limits.APIs),
		logger:       logger,
		stop:         newSequence(logger),
	}
	c.sessions = session.New(cfg.AdminIdleTimeout, cfg.AdminSessionLifetime, cfg.AdminSessions, c.sessionEnded)
	c.deadline.life, c.deadline.end = context.WithCancel(context.Background())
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
	// Lock deployment first, then the security log.
	ownership, err := store.LockDeployment(cfg.Database)
	if err != nil {
		return c.abandonOpen(err)
	}
	logOwner, err := ownLog(cfg.AuditLog)
	if err != nil {
		return c.abandonOpen(errors.Join(err, ownership.Close()))
	}
	st, err := store.OpenStore(ctx, cfg.Database)
	if err != nil && !errors.Is(err, store.ErrUnavailable) {
		return c.abandonOpen(errors.Join(err, closeOwner(logOwner), ownership.Close()))
	}
	auditSigner := cfg.AuditSigner
	if auditSigner == nil && c.Signer() != nil {
		auditSigner = func(message []byte) (string, []byte, error) {
			return c.Signer().Checkpoint(message)
		}
	}
	log := openAuditLog(logOwner, cfg.AuditLog, audit.Settings{MaxBytes: cfg.AuditMaxBytes, MaxFiles: cfg.AuditMaxFiles, WhenFull: cfg.AuditWhenFull, Queue: cfg.AuditQueue, Window: cfg.AuditSyncWindow, Append: cfg.AuditAppend, Privacy: cfg.AuditPrivacy, OutcomeWindow: cfg.AuditOutcomeWindow, Timeout: cfg.AuditTimeout, Signer: auditSigner, Storage: cfg.AuditStorage})
	held := holdings{log: log, store: st, lock: ownership}
	if _, refused := errors.AsType[*audit.SchemaError](log.OpenErr()); refused {
		// The log released its owner without starting a writer.
		held.log = nil
		return c.abandonOpen(c.failOpen(ctx, log.OpenErr(), held))
	}
	if openErr := log.OpenErr(); errors.Is(openErr, securitylog.ErrHeld) || errors.Is(openErr, securitylog.ErrUnsafe) {
		return c.abandonOpen(c.failOpen(ctx, openErr, held))
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.adopt(held) {
		return c.failOpen(ctx, ErrStopped, held)
	}
	// From here on a stop releases what is held. It waits for this Open, which
	// writes records and reads the database like any other producer.
	if !log.Register() {
		return ErrStopped
	}
	defer log.Release()
	if c.stopped() {
		return ErrStopped
	}
	c.phase = phaseOpen
	ctx = c.deadline.life // from here the lock is held, so a stop must end the reads
	if err != nil {
		c.unavailable(stateStore, err.Error())
		return nil
	}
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
	if err := c.loadPermitUse(ctx, st); err != nil {
		c.logger.Error("loading persisted permission use", "error", err)
	}
	c.reconcile(c.clock.Now())
	return nil
}
