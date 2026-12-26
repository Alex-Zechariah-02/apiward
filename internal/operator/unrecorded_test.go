// Operator commands whose change is in force when the security log fails to
// confirm it.

package operator

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// A command that fails after its change was committed says what is in force and
// what to do next, so nobody reads the failure as "nothing changed".
func TestOperatorNamesCommittedChange(t *testing.T) {
	t.Parallel()
	for command, want := range map[string]string{
		"install":       "installed, but the enrolment secret was not written: enrol root for a new one",
		"enrol":         "any earlier password and sessions of root no longer sign in, and its new enrolment secret was not written: enrol it again",
		"disable":       "disabled root",
		"migrate":       "migrated ",
		"recover-clock": "reset clock high_water from ",
		"restore":       "restored ",
	} {
		t.Run(command, func(t *testing.T) {
			t.Parallel()
			o := testOperator(t)
			flags := map[string]string{"admin": "root", "permissions": "read"}
			if command == "restore" {
				flags = restoreFixture(t, o)
				o.config.AuditLog = filepath.Join(filepath.Dir(o.config.Database), "restore-audit.log")
			} else {
				prepareMutation(t, o.config.Database, command)
			}
			// Every write after the intent rotates the log and signs a checkpoint,
			// which waits here until the command has given up on its record.
			o.config.AuditMaxBytes = 1
			o.config.AuditMaxFiles = 16
			o.config.AuditTimeout = 3 * time.Second
			release := make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			t.Cleanup(free)
			o.config.Signer = func() (audit.Signer, error) {
				return func([]byte) (string, []byte, error) {
					if logged(t, o.config.AuditLog, audit.TransitionIntent) {
						<-release
					}
					return "k1", make([]byte, 64), nil
				}, nil
			}
			c, known := Find(command)
			if !known {
				t.Fatalf("no command %s", command)
			}
			code, err := c.run(o, flags)
			free()
			if code != 1 || !errors.Is(err, audit.ErrTimedOut) {
				t.Fatalf("exit %d, %v, want a record that timed out", code, err)
			}
			failed, ok := errors.AsType[*unrecorded](err)
			if !ok || failed.missing() != missingRecord || !strings.HasPrefix(failed.done, want) {
				t.Errorf("error %v does not say %q", err, want)
			}
		})
	}
}

// When only the receipt fails, the error does not say that the log lacks the record.
func TestOperatorNamesMissingReceipt(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	st, err := store.OpenStore(t.Context(), o.config.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := o.openAudit(); err != nil {
		t.Fatal(err)
	}
	failed, ok := errors.AsType[*unrecorded](o.settle(st, "fixture-install", "installed"))
	if !ok || !logged(t, o.config.AuditLog, audit.TransitionCommitted) {
		t.Fatalf("a closed database after the record: %+v", failed)
	}
	if got := failed.missing(); got != missingReceipt {
		t.Errorf("a missing receipt reads %q", got)
	}
}
