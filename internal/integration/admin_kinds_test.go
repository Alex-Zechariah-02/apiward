// The change history names each operation on an administrator by its own
// kind, whether the operator's command or the administrator did it.

package integration

import (
	"net/http"
	"slices"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

func TestAdministratorOperationKinds(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	ops, password := addAdmin(e, gatewaytest.Binaries.Plain, "ops", "read")
	change := string(gatewaytest.MustJSON(map[string]string{"current_password": password, "new_password": testPassword()}))
	if code, answer, _ := e.As(ops, http.MethodPut, "/admin/password", change); code != http.StatusNoContent {
		t.Fatalf("password change: %d %s", code, answer)
	}
	e.Stop()
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "disable", "--admin", "ops"); code != 0 {
		t.Fatalf("disable: exit %d\n%s", code, out)
	}
	e.Start(gatewaytest.Binaries.Plain)

	var kinds []string
	for _, entry := range historyItems(e, e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)) {
		if entry.Target == "ops" {
			kinds = append(kinds, entry.Kind)
		}
	}
	// The operations above, in their order.
	want := []string{"operator.enrol", "admin.enrol", "admin.password", "operator.disable"}
	if !slices.Equal(kinds, want) {
		t.Fatalf("the history of ops holds %v, want %v", kinds, want)
	}
}
