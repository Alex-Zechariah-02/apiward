// ParsePermissions refuses an unknown name without copying the given list
// into the error: an operator can paste a secret where a name was expected.

package store_test

import (
	"crypto/rand"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestParsePermissionsHidesValue(t *testing.T) {
	t.Parallel()
	secret := rand.Text()
	_, err := store.ParsePermissions("view_status," + secret)
	if err == nil {
		t.Fatal("ParsePermissions accepted an unknown name")
	}
	if err.Error() != "unknown permission name" {
		t.Fatalf("error %q may repeat the given value", err)
	}
}
