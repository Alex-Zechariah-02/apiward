// Administrator commands: enrol adds or resets an administrator with a
// one-time secret, and disable stops one administrator's access at once.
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
	t := store.TransitionRecord{ID: fmt.Sprintf("operator:enrol:%s:%s", name, randomHex(8)), Kind: store.KindOperatorEnrol, Actor: o.actor, Target: name, Digest: "operator"}
	granted := name + " (" + strings.Join(permissions.Names(), ", ") + ")"
	if err := o.record(audit.Event{Kind: audit.TransitionIntent, Transition: t.ID, Target: granted}); err != nil {
		return 1, err
	}
	if err := st.IssueEnrolment(o.ctx, t, e, now); err != nil {
		return 1, o.recordFailed(t.ID, t.Target, err)
	}
	if err := o.record(audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID}); err != nil {
		return 1, err
	}
	if err := o.markAudited(st, t.ID, time.Now()); err != nil {
		return 1, err
	}
	if err := deliverEnrolment(fmt.Sprintf("%s (%v)", name, permissions.Names()), e.ExpiresAt, secret); err != nil {
		return 1, fmt.Errorf("the enrolment secret was not written (%w); enrol again for a new one", err)
	}
	return 0, nil
}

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

	t := store.TransitionRecord{ID: fmt.Sprintf("operator:disable:%s:%s", name, randomHex(8)), Kind: store.KindDisable, Actor: o.actor, Target: name, Digest: "operator"}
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
	if err := o.record(audit.Event{Kind: audit.TransitionCommitted, Transition: t.ID}); err != nil {
		return 1, err
	}
	if err := o.markAudited(st, t.ID, time.Now()); err != nil {
		return 1, err
	}
	fmt.Printf("disabled %s: its password and sessions no longer sign in; a new enrolment restores access\n", name)
	return 0, nil
}
