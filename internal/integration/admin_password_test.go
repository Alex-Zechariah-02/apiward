// Password changes through the Admin API: a refusal names the field at
// fault, and a rejected new password also names the reason it failed.

package integration

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
)

// A refused password change names the field at fault and a rejected new
// password its reason; a change ends the administrator's other sessions.
func TestPasswordChangeNamesItsReason(t *testing.T) {
	t.Parallel()
	e, secret := installEnv(t, gatewaytest.Binaries.Plain)
	password := testPassword()
	if code, _ := enrol(e, "root", secret, password); code != http.StatusCreated {
		t.Fatal("enrolment failed")
	}
	root := e.MustLogin("root", password)

	// A new password that is not valid UTF-8 is refused at body decoding,
	// before the password rule runs, so no case here names "not_text".
	for _, tc := range []struct {
		reason string
		next   string
	}{
		{"too_short", strings.Repeat("a", 14)},
		{"too_long", strings.Repeat("b", 257)},
		{"too_common", "demon1q2w3e4r5t"},
	} {
		body := string(gatewaytest.MustJSON(map[string]string{"current_password": password, "new_password": tc.next}))
		code, answer, _ := e.As(root, http.MethodPut, "/admin/password", body)
		refusal := fromJSON[map[string]string](t, answer)
		if code != http.StatusBadRequest || refusal["error"] != "bad_request" || refusal["field"] != "new_password" || refusal["reason"] != tc.reason {
			t.Errorf("%s: %d %s", tc.reason, code, answer)
		}
	}

	// A wrong current password is refused and named.
	changed := testPassword()
	wrong := string(gatewaytest.MustJSON(map[string]string{"current_password": "a-wrong-password-value", "new_password": changed}))
	code, answer, _ := e.As(root, http.MethodPut, "/admin/password", wrong)
	refusal := fromJSON[map[string]string](t, answer)
	if code != http.StatusUnauthorized || refusal["error"] != "unauthenticated" || refusal["field"] != "current_password" {
		t.Fatalf("wrong current password: %d %s", code, answer)
	}

	// The change ends the administrator's other sessions.
	second := e.MustLogin("root", password)
	change := string(gatewaytest.MustJSON(map[string]string{"current_password": password, "new_password": changed}))
	if code, answer, _ := e.As(root, http.MethodPut, "/admin/password", change); code != http.StatusNoContent {
		t.Fatalf("password change: %d %s", code, answer)
	}
	ended := string(gatewaytest.MustJSON(map[string]string{"current_password": changed, "new_password": testPassword()}))
	code, answer, _ = e.As(second, http.MethodPut, "/admin/password", ended)
	refusal = fromJSON[map[string]string](t, answer)
	if _, named := refusal["field"]; code != http.StatusUnauthorized || refusal["error"] != "unauthenticated" || named {
		t.Fatalf("second session after the change: %d %s", code, answer)
	}
}

func TestEnrolmentNamesItsReason(t *testing.T) {
	t.Parallel()
	e, secret := installEnv(t, gatewaytest.Binaries.Plain)

	for _, tc := range []struct {
		reason   string
		password string
	}{
		{"too_short", strings.Repeat("a", 14)},
		{"too_long", strings.Repeat("b", 257)},
		{"too_common", "demon1q2w3e4r5t"},
	} {
		body := string(gatewaytest.MustJSON(map[string]string{"name": "root", "secret": secret, "password": tc.password}))
		code, answer, _ := e.AdminSend(http.MethodPost, "/admin/enrol", body, "Origin", e.AdminOrigin())
		refusal := fromJSON[map[string]string](t, answer)
		if code != http.StatusBadRequest || refusal["error"] != "bad_request" || refusal["field"] != "password" || refusal["reason"] != tc.reason {
			t.Errorf("%s: %d %s", tc.reason, code, answer)
		}
	}

	if code, answer := enrol(e, "root", secret, testPassword()); code != http.StatusCreated {
		t.Fatalf("enrolment after refused passwords: %d %s", code, answer)
	}
}
