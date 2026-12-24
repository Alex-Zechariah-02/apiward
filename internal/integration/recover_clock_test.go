// Offline clock-recovery command tests (recover-clock).

package integration

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// The rename makes the write atomic: fault.WallOffset reads a missing or partial file as 0.
func setOffset(t testing.TB, path string, offset time.Duration) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(offset.Milliseconds(), 10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func setHighWater(t *testing.T, dbPath string, when time.Time) {
	t.Helper()
	db, err := sql.Open("sqlite", store.DatabaseURI(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE deployment SET high_water = ? WHERE id = 1`, when.UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

func TestRecoverClockNoChangeWhenBehind(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "recover-clock")
	if code != 0 {
		t.Fatalf("recover-clock exited %d, want 0: %s", code, out)
	}
	if !strings.Contains(strings.ToLower(out), "no change") {
		t.Fatalf("output %q does not say no change", out)
	}
}

func TestRecoverClockResetsHighWater(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	ahead := time.Now().Add(24 * time.Hour)
	setHighWater(t, e.Database, ahead)

	e.Start(gatewaytest.Binaries.Plain)
	if state := e.Status().State; state != "clock_regression" {
		t.Fatalf("state %q before recovery, want clock_regression", state)
	}
	e.Stop()

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "recover-clock")
	if code != 0 {
		t.Fatalf("recover-clock exited %d, want 0: %s", code, out)
	}

	e.Start(gatewaytest.Binaries.Plain)
	status, body := e.Get("/a/x", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "alice"))
	if status != http.StatusOK {
		t.Fatalf("GET /a/x after recovery: %d %s", status, body)
	}
}

func TestRecoverClockEndsTimedAuthority(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	admin := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)

	role := "READER"
	first := e.MustOverride(admin, controller.OverrideRequest{
		Type: store.OverrideException, Control: store.ControlPermit, Operation: "write-a", Role: &role, ExpiresInSeconds: 600,
	}, gatewaytest.RevisionTag(1), "override-clock-reset-01")
	second := e.MustOverride(admin, controller.OverrideRequest{
		Type: store.OverrideContainment, Control: store.ControlOperation, Operation: "read-b", ExpiresInSeconds: 600,
	}, gatewaytest.RevisionTag(1), "override-clock-reset-02")
	cand := e.ProtectedPolicy()
	cand.Roles = append(cand.Roles, policy.Role{ID: "EXTRA"})
	_, activated := e.ProvisionalFrom(admin, cand, 1, 600, "provisional-clock-reset-01")
	e.Stop()

	ahead := time.Now().Add(24 * time.Hour)
	setHighWater(t, e.Database, ahead)

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "recover-clock")
	if code != 0 {
		t.Fatalf("recover-clock exited %d, want 0: %s", code, out)
	}

	if prov := gatewaytest.QueryInt(t, e.Database, `SELECT coalesce(provisional, 0) FROM base WHERE id = 1`); prov != 0 {
		t.Fatalf("provisional = %d, want 0", prov)
	}
	if disp := gatewaytest.QueryString(t, e.Database, `SELECT coalesce(disposition, '') FROM activation WHERE revision = ?`, activated.Provisional); disp != store.DispositionTimedOut {
		t.Fatalf("activation disposition = %q, want %q", disp, store.DispositionTimedOut)
	}
	if active := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM override WHERE status = 'active'`); active != 0 {
		t.Fatalf("%d active overrides remain, want 0", active)
	}
	if expired := gatewaytest.QueryInt(t, e.Database, `SELECT COUNT(*) FROM override WHERE status = 'expired'`); expired != 2 {
		t.Fatalf("%d expired overrides, want 2", expired)
	}

	var intents, resets int
	for _, ev := range auditRecords(e) {
		value, present := ev["transition"]
		if !present {
			continue
		}
		tr, ok := value.(string)
		if !ok {
			t.Fatalf("transition is %T, want string", value)
		}
		if !strings.HasPrefix(tr, "operator-clock-reset:") {
			continue
		}
		switch ev["kind"] {
		case audit.TransitionIntent:
			intents++
		case "operator.clock_reset":
			resets++
			oldMark, err := time.Parse(time.RFC3339Nano, fmt.Sprint(ev["old_high_water"]))
			if err != nil {
				t.Fatalf("old_high_water = %v: %v", ev["old_high_water"], err)
			}
			if oldMark.UnixMilli() != ahead.UnixMilli() {
				t.Fatalf("old_high_water = %v, want seeded %s", oldMark, ahead.UTC())
			}
			newMark, err := time.Parse(time.RFC3339Nano, fmt.Sprint(ev["new_high_water"]))
			if err != nil {
				t.Fatalf("new_high_water = %v: %v", ev["new_high_water"], err)
			}
			if stored := int64(gatewaytest.QueryInt(t, e.Database, `SELECT high_water FROM deployment WHERE id = 1`)); newMark.UnixMilli() != stored {
				t.Fatalf("new_high_water = %v, want reset high_water %d", newMark, stored)
			}
			ended, ok := ev["ended_transitions"].([]any)
			if !ok {
				t.Fatalf("ended_transitions is %T, want []any", ev["ended_transitions"])
			}
			got := make([]string, 0, len(ended))
			for _, id := range ended {
				got = append(got, fmt.Sprint(id))
			}
			want := []string{
				tr,
				fmt.Sprintf("%s:override:%d", tr, first.Override),
				fmt.Sprintf("%s:override:%d", tr, second.Override),
			}
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Fatalf("ended_transitions = %v, want %v", got, want)
			}
		}
	}
	if intents < 1 || resets != 1 {
		t.Fatalf("audit records: intents=%d resets=%d, want >=1 and 1", intents, resets)
	}

	e.Start(gatewaytest.Binaries.Plain)
	if status, _ := e.Get("/a/x", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "alice")); status != http.StatusOK {
		t.Fatalf("GET /a/x after recovery: %d, want 200", status)
	}
	if status, _ := e.Get("/b/x", "Authorization", "Bearer "+gatewaytest.Issuer.TokenFor(t, "bob")); status != http.StatusOK {
		t.Fatalf("GET /b/x after recovery (containment override ended): %d, want 200", status)
	}
}

func TestRecoverClockRefusedWhileRunning(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "recover-clock")
	if code == 0 {
		t.Fatalf("recover-clock succeeded while gateway was running: %s", out)
	}
	if !strings.Contains(out, store.ErrHeld.Error()) {
		t.Fatalf("expected lock refusal message, got: %s", out)
	}
}
