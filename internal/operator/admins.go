// Administrator commands: enrol adds or resets an administrator with a
// one-time secret, and disable takes one administrator's access away.
// Each writes its intent, the store transaction and its commitment record.

package operator

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/session"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

const enrolmentPrefix = "enrolment secret for "

// deliverEnrolment writes a one-time enrolment secret to standard output for
// the operator who ran the command: the one place a command prints a secret.
func deliverEnrolment(label string, expires time.Time, secret string) error {
	_, err := fmt.Printf(enrolmentPrefix+"%s, valid until %s: %s\n", label, expires.UTC().Format(time.RFC3339), secret)
	return err
}

func runEnrol(o *operatorContext, flags map[string]string) (code int, err error) {
	name := flags["admin"]
	if !store.IsAdminName(name) {
		return 1, errors.New("administrator name is not valid")
	}
	permissions, err := store.ParsePermissions(flags["permissions"])
	if err != nil {
		return 1, err
	}
	st, err := store.OpenStore(o.ctx, o.config.Database)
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

	now := time.Now()
	secret := session.NewToken()
	e := store.Enrolment{Name: name, Secret: session.Hash(secret), Permissions: permissions, ExpiresAt: now.Add(enrolmentLifetime)}
	t := store.TransitionRecord{ID: store.IDIssue.ID(name, randomHex(8)), Kind: store.KindOperatorEnrol, Actor: o.actor, Target: name, Digest: "operator"}
	granted := name + " (" + strings.Join(permissions.Names(), ", ") + ")"
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Target: granted}); err != nil {
		return 1, err
	}
	if err := st.IssueEnrolment(o.ctx, t, e, now); err != nil {
		return 1, o.recordFailed(t.ID, t.Target, err)
	}
	done := fmt.Sprintf("any earlier password and sessions of %s no longer sign in, and its new enrolment secret was not written: enrol it again", name)
	if err := o.settle(st, t.ID, done); err != nil {
		return 1, err
	}
	if err := deliverEnrolment(fmt.Sprintf("%s (%v)", name, permissions.Names()), e.ExpiresAt, secret); err != nil {
		return 1, &unprinted{done, err}
	}
	return 0, nil
}

// unprinted is a change in force whose result could not be printed.
type unprinted struct {
	done string // what is in force, and what to do next
	err  error
}

func (e *unprinted) Error() string { return e.done + ": " + e.err.Error() }

func (e *unprinted) Unwrap() error { return e.err }

func runDisable(o *operatorContext, flags map[string]string) (code int, err error) {
	name := flags["admin"]
	if !store.IsAdminName(name) {
		return 1, errors.New("administrator name is not valid")
	}
	st, err := store.OpenStore(o.ctx, o.config.Database)
	if err != nil {
		return 1, err
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			code, err = 1, errors.Join(err, closeErr)
		}
	}()
	if _, found, err := st.Administrator(o.ctx, name); err != nil {
		return 1, err
	} else if !found {
		return 1, errors.New("no administrator has the given name")
	}
	if err := o.openAudit(); err != nil {
		return 1, err
	}

	t := store.TransitionRecord{ID: store.IDDisable.ID(name, randomHex(8)), Kind: store.KindDisable, Actor: o.actor, Target: name, Digest: "operator"}
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Target: name}); err != nil {
		return 1, err
	}
	err = st.DisableAdministrator(o.ctx, t, name, time.Now())
	if errors.Is(err, store.ErrNotUpdated) {
		return 1, o.recordFailed(t.ID, name, errors.New("no administrator has the given name"))
	}
	if err != nil {
		return 1, o.recordFailed(t.ID, name, err)
	}
	done := fmt.Sprintf("disabled %s: its password and sessions no longer sign in; a new enrolment restores access", name)
	if err := o.settle(st, t.ID, done); err != nil {
		return 1, err
	}
	fmt.Println(done)
	return 0, nil
}
