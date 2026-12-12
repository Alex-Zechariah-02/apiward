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
