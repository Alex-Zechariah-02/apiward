// Operator commands: install, migrate and Run, which looks the command up in
// table.go (administrator commands in admins.go).

package operator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"syscall"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Local operator commands. They run only on the gateway host, never over
// HTTP, and act on the database and audit log named in the gateway's own
// configuration file. Each needs the gateway stopped: the database's
// exclusive lock refuses them while it runs.

const (
	// A day lets the secret be handed over out of band; an unused one then
	// expires.
	enrolmentLifetime = 24 * time.Hour
	backupFormat      = "gateway-backup-1"
)

// Config is the part of the gateway's settings an operator command needs:
// the deployment's files, audit log limits and the trust key files, which no
// command may overwrite.
type Config struct {
	Database      string
	AuditLog      string
	AuditMaxBytes int64
	AuditMaxFiles int
	// AuditOutcomeWindow is the gateway's outcome window: a command that
	// opens the audit log first records the outcomes an unclean stop left
	// unknown.
	AuditOutcomeWindow time.Duration
	// AuditStorage is the gateway's: commands read the archive folder and move
	// nothing, and one that finds the disk full releases the reserve file.
	AuditStorage  audit.Storage
	AuditWhenFull string
	AuditAppend   bool
	AuditTimeout  time.Duration
	KeyFiles      []string
	// IdentityKey is the identity assertion's signing key file, which
	// install creates when it is missing; empty when signing is off.
	IdentityKey string
	// Signer gives the signer of the audit checkpoints, read when a command
	// opens the log (after install has created the key); a nil signer writes
	// none.
	Signer func() (audit.Signer, error)
}

// operatorContext is the deployment an operator command acts on and who
// runs it.
type operatorContext struct {
	ctx    context.Context
	config Config
	audit  *audit.AuditLog
	owner  *securitylog.Owner
	actor  string
}

// operatorActor names who ran the command: the operating system account, as
// the commands run only on the gateway host; unknown when it cannot be read.
func operatorActor() string {
	account, err := user.Current()
	if err != nil || account.Username == "" {
		return "operator:unknown"
	}
	return "operator:" + account.Username
}

// openAudit opens the deployment's audit log, its checkpoints signed as the
// gateway signs its own. A command does not wait for a log that cannot be opened
// now: it fails before it changes anything. Commands that act on an existing
// database call it only after that database proved not to be held by a running
// gateway, whose audit log has a single writer.
func (o *operatorContext) openAudit() error {
	signer, err := o.config.Signer()
	if err != nil {
		return fmt.Errorf("loading the checkpoint signer: %w", err)
	}
	settings := o.config.auditSettings(signer)
	if o.owner != nil {
		o.audit = audit.OpenOwned(o.owner, settings)
	} else {
		o.audit = audit.OpenAudit(o.config.AuditLog, settings)
	}
	err = o.audit.OpenErr()
	if err == nil {
		return nil
	}
	// The end of the log gives its lock back, and names err again when it is not open.
	if closed := o.close(); !errors.Is(closed, err) {
		err = errors.Join(err, closed)
	}
	o.audit, o.owner = nil, nil
	return err
}

// auditSettings are the settings a command opens the audit log with. The
// queue, sync window, address privacy, stall limit and path check keep their zero
// values: a command waits for each record it writes, records no client address of
// its own, has no requests to refuse and has checked the paths already.
func (c Config) auditSettings(signer audit.Signer) audit.Settings {
	return audit.Settings{MaxBytes: c.AuditMaxBytes, MaxFiles: c.AuditMaxFiles, WhenFull: c.AuditWhenFull, Append: c.AuditAppend,
		OutcomeWindow: c.AuditOutcomeWindow, Signer: signer, Storage: c.AuditStorage, Passive: true}
}

// close writes the command's queued audit events and ends the log. It returns what
// the log could not do, once no worker can change its files any more, however long
// that takes.
func (o *operatorContext) close() error {
	if o.audit == nil {
		return nil
	}
	return o.audit.Close(context.Background())
}

// release closes the log and then gives back the deployment lock. unsaved is what
// the log could not do, or has not done within its bound: both locks then stay held
// until the process exits. locks is the error of giving a lock back.
func (o *operatorContext) release(lock *os.File) (unsaved, locks error) {
	if o.audit == nil {
		var err error
		if o.owner != nil {
			err = o.owner.Close()
		}
		return nil, errors.Join(err, lock.Close())
	}
	o.audit.Drain(time.Now().Add(audit.AuditDrainWait))
	closed, released := make(chan error, 1), make(chan error, 1)
	go func() {
		closed <- o.close()
		released <- lock.Close()
	}()
	select {
	case locks = <-released:
		return <-closed, locks
	case <-time.After(audit.AuditDrainWait):
		return o.audit.Ended(), nil
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func runInstall(o *operatorContext, flags map[string]string) (code int, err error) {
	name := flags["admin"]
	if !store.IsAdminName(name) {
		return 1, errors.New("administrator name is not valid")
	}
	// An installed deployment is refused before the key: a new key there
	// would replace the identity its upstreams trust. CreateStore's
	// exclusive create still refuses one that appears after this check.
	if _, err := os.Lstat(o.config.Database); err == nil {
		return 1, fmt.Errorf("installing: %s already exists; install creates a new deployment only", o.config.Database)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 1, fmt.Errorf("installing: %w", err)
	}
	// The key comes before the database: an install that fails here leaves
	// no database, so it can be run again.
	if created, err := createIdentityKey(o.config.IdentityKey); err != nil {
		return 1, fmt.Errorf("creating the identity key: %w", err)
	} else if created {
		fmt.Printf("created the identity assertion key %s\n", o.config.IdentityKey)
	}
	if err := o.openAudit(); err != nil {
		return 1, err
	}

	now := time.Now()
	installation := randomHex(16)
	secret := session.NewToken()
	first := store.Enrolment{Name: name, Secret: session.Hash(secret), Permissions: store.PermAll, ExpiresAt: now.Add(enrolmentLifetime)}
	t := store.TransitionRecord{ID: store.IDInstall.ID(installation), Kind: store.KindInstall, Actor: o.actor, Target: name, Digest: "operator"}
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Target: name}); err != nil {
		return 1, err
	}
	st, err := store.CreateStore(o.ctx, o.config.Database, installation, first, t, now)
	if err != nil {
		return 1, o.recordFailed(t.ID, name, fmt.Errorf("installing: %w", err))
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			code, err = 1, errors.Join(err, closeErr)
		}
	}()
	if err := o.settle(st, t.ID, fmt.Sprintf("installed, but the enrolment secret was not written: enrol %s for a new one", name)); err != nil {
		return 1, err
	}

	_, err = fmt.Printf("installed %s (installation %s, mode %s)\n", o.config.Database, installation, store.ModeBootstrap)
	if err == nil {
		err = deliverEnrolment(name, first.ExpiresAt, secret)
	}
	if err != nil {
		return 1, fmt.Errorf("installed, but the enrolment secret was not written (%w); enrol %s for a new one", err, name)
	}
	return 0, nil
}

func runMigrate(o *operatorContext) (code int, err error) {
	st, from, err := store.OpenForMigration(o.ctx, o.config.Database)
	if err != nil {
		return 1, err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			code, err = 1, errors.Join(err, closeErr)
		}
	}()
	if err := o.openAudit(); err != nil {
		return 1, err
	}

	t := store.TransitionRecord{
		ID:     store.IDMigrate.ID(store.DatabaseVersion, randomHex(8)),
		Kind:   store.KindMigrate,
		Actor:  o.actor,
		Target: fmt.Sprintf("schema version %d", store.DatabaseVersion),
		Digest: "operator",
	}
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Target: t.Target}); err != nil {
		return 1, err
	}
	if err := st.Migrate(o.ctx, from, t, time.Now()); err != nil {
		return 1, o.recordFailed(t.ID, t.Target, fmt.Errorf("migrating: %w", err))
	}
	done := fmt.Sprintf("migrated %s from schema version %d to %d", o.config.Database, from, store.DatabaseVersion)
	if err := o.settle(st, t.ID, done); err != nil {
		return 1, err
	}
	fmt.Println(done)
	return 0, nil
}

// Run runs the operator command with its flags on the deployment cfg names;
// flags["config"] is the configuration file's path. It holds the
// deployment's lock for the whole command, across restore's SQLite file
// replacement, and returns the exit code.
func Run(command string, cfg Config, flags map[string]string) (code int, err error) {
	c, known := Find(command)
	if !known {
		return 1, errors.New("unknown operator command")
	}
	// No deadline: a command runs in the foreground with the gateway
	// stopped and a fixed bound would fail a large backup. Ctrl+C or a stop
	// signal cancels the context instead of killing the process, so the
	// database work aborts and the deferred cleanup (lock, staged files, the
	// audit log's drain) still runs; SQLite recovers from its log.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	o := &operatorContext{ctx: ctx, config: cfg, actor: operatorActor()}
	if err := CheckPaths(flags["config"], o.config, command, flags); err != nil {
		return 1, err
	}
	lock, err := store.LockDeployment(o.config.Database)
	if err != nil {
		return 1, err
	}
	defer func() {
		unsaved, locks := o.release(lock)
		if unsaved != nil {
			// The command's result is unchanged.
			slog.Error("audit log not closed completely", "error", unsaved)
		}
		if code == 0 && locks != nil {
			slog.Error("locks not released completely", "error", locks)
			code = 1
		}
	}()
	owner, err := securitylog.Own(o.config.AuditLog)
	if err != nil {
		return 1, err
	}
	o.owner = owner
	return c.run(o, flags)
}
