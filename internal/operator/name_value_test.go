// An invalid administrator name is refused without copying the given value
// into the error: an operator can paste a secret where a name was expected.

package operator

import (
	"crypto/rand"
	"testing"
)

func TestInvalidAdminNameHidesValue(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	code, err := runEnrol(&operatorContext{}, map[string]string{"admin": "bad name " + secret})
	if code != 1 || err == nil {
		t.Fatalf("exit %d, error %v: want a refusal", code, err)
	}
	if err.Error() != "administrator name is not valid" {
		t.Fatalf("error %q may repeat the given name", err)
	}
}

func TestMissingAdminHidesName(t *testing.T) {
	t.Parallel()
	o := testOperator(t)
	installDatabase(t, o.config.Database)
	name := "0123456789abcdef0123456789abcdef"
	code, err := runDisable(o, map[string]string{"admin": name})
	if code != 1 || err == nil {
		t.Fatalf("exit %d, error %v: want a refusal", code, err)
	}
	if err.Error() != "no administrator has the given name" {
		t.Fatalf("error %q may repeat the given name", err)
	}
}
