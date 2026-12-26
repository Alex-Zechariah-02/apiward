// An enrolment whose secret cannot be printed.

package operator

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Serial: replaces os.Stdout, which the command prints the secret to.
func TestUnprintedEnrolmentNamesTheEndedAccess(t *testing.T) {
	o := testOperator(t)
	prepareMutation(t, o.config.Database, "enrol")
	closed, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = closed
	defer func() { os.Stdout = stdout }()
	code, err := runEnrol(o, map[string]string{"admin": "root", "permissions": "read"})
	const want = "any earlier password and sessions of root no longer sign in, and its new enrolment secret was not written: enrol it again"
	failed, ok := errors.AsType[*unprinted](err)
	if code != 1 || !ok || failed.done != want {
		t.Errorf("exit %d, %v, want %q", code, err, want)
	}
}
