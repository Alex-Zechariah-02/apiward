// Disabling an administrator: the operator command refuses to run beside the
// gateway and then stops the password, and a reset stops the old password
// before the new secret is used.

package integration

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func TestOperatorDisablesAdministrator(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	_, departed := addAdmin(e, gatewaytest.Binaries.Plain, "ops", "read,manage_policy")
	_, forgotten := addAdmin(e, gatewaytest.Binaries.Plain, "lead", "read")
	leaving := e.MustLogin("ops", departed)
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "disable", "--admin", "ops"); code != 1 || !strings.Contains(out, store.ErrHeld.Error()) {
		t.Fatalf("disable while the gateway runs: exit %d\n%s", code, out)
	}
	if code, _, _ := e.As(leaving, http.MethodGet, "/admin/session", ""); code != http.StatusOK {
		t.Fatalf("session after the refused disable: %d", code)
	}
	e.MustLogin("ops", departed)
	e.Stop()
	if out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "disable", "--admin", "ops"); code != 0 {
		t.Fatalf("disable ops: exit %d\n%s", code, out)
	}
	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "enrol", "--admin", "lead", "--permissions", "read")
	if code != 0 {
		t.Fatalf("reset lead: exit %d\n%s", code, out)
	}
	e.Start(gatewaytest.Binaries.Plain)
	if _, code := e.Login("ops", departed); code != http.StatusUnauthorized {
		t.Errorf("login as the disabled administrator: %d", code)
	}
	if _, code := e.Login("lead", forgotten); code != http.StatusUnauthorized {
		t.Errorf("login as the reset administrator: %d", code)
	}
	status, body, _ := e.HarnessCall(http.MethodGet, "/admin/administrators", "")
	var list struct {
		Items []struct{ Name, Status string } `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal([]byte(body), &list) != nil {
		t.Fatalf("administrators: %d %s", status, body)
	}
	statuses := make(map[string]string, len(list.Items))
	for _, a := range list.Items {
		statuses[a.Name] = a.Status
	}
	for _, name := range []string{"ops", "lead"} {
		got, found := statuses[name]
		if !found {
			t.Errorf("%s is missing from the administrators list", name)
			continue
		}
		if got != "quarantined" {
			t.Errorf("%s has status %q after the operator's command", name, got)
		}
	}
	if code, body := enrol(e, "lead", gatewaytest.EnrolmentSecret(t, out), testPassword()); code != http.StatusCreated {
		t.Errorf("the new enrolment after the reset: %d %s", code, body)
	}
}
