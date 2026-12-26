// Traffic coverage across a real gateway restart during an active trial:
// after restart, covers_from starts at the new process's recording start,
// complete is false, and previous is null.

package admin

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/controller"
	"github.com/Alex-Zechariah-02/apiward/internal/issuertest"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
	"github.com/Alex-Zechariah-02/apiward/internal/storetest"
)

func TestTrafficCoverageAcrossRestartDuringTrial(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	key := filepath.Join(dir, "issuer.pem")
	if err := os.WriteFile(key, issuer.PublicPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(dir, "gateway.db")
	auditLog := filepath.Join(dir, "audit.log")
	trial := storetest.Protected()
	trial.Roles = append(trial.Roles, policy.Role{ID: "TRIAL"})
	storetest.Seed(t, database, storetest.Protected(), storetest.Options{
		Provisional: &trial,
		Deadline:    time.Now().UTC().Add(50 * time.Second),
	})

	cfg := controller.Config{
		Database: database, AuditLog: auditLog, AdminListen: "127.0.0.1:1",
		JWT: pipeline.TrustConfig{
			Issuer:   issuertest.Name,
			Audience: issuertest.Audience,
			Keys:     []pipeline.VerificationKey{{Kid: issuertest.KeyID, PublicKeyFile: key}},
		},
	}

	// First gateway process decides a request under the trial, then stops cleanly.
	first, err := controller.Prepare(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Open(); err != nil {
		t.Fatal(err)
	}
	first.Observations().Record(audit.Event{
		RequestID: "before-restart", Time: time.Now().UTC(), Decision: "forwarded", Status: http.StatusOK,
	})
	if err := first.Stop(); err != nil {
		t.Fatalf("stopping first controller: %v", err)
	}

	// Second gateway process starts during the same active trial.
	beforeRestart := time.Now().UTC()
	second, err := controller.Prepare(cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := second.Stop(); err != nil {
			t.Logf("stop second controller: %v", err)
		}
	})
	afterRestart := time.Now().UTC()

	srv := testServer(second)
	provRec := httptest.NewRecorder()
	srv.handleProvisional(provRec, httptest.NewRequest(http.MethodGet, "/admin/provisional", nil), caller{})
	var prov struct {
		Activation struct {
			ActivatedAt time.Time `json:"activated_at"`
		} `json:"activation"`
	}
	if provRec.Code != http.StatusOK || json.Unmarshal(provRec.Body.Bytes(), &prov) != nil {
		t.Fatalf("GET /admin/provisional: %d %s", provRec.Code, provRec.Body)
	}
	activatedAt := prov.Activation.ActivatedAt

	readTraffic := func() (total int, covers time.Time, complete bool, prev *totals) {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.handleTraffic(rec, httptest.NewRequest(http.MethodGet, "/admin/traffic?window=300", nil), caller{})
		var body struct {
			Total      int       `json:"total"`
			CoversFrom time.Time `json:"covers_from"`
			Complete   bool      `json:"complete"`
			Previous   *totals   `json:"previous"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("GET /admin/traffic: %d %s", rec.Code, rec.Body)
		}
		return body.Total, body.CoversFrom, body.Complete, body.Previous
	}

	total, covers, complete, prev := readTraffic()
	if total != 0 || complete || prev != nil {
		t.Fatalf("after restart: total=%d complete=%t previous=%+v, want 0, false, nil", total, complete, prev)
	}
	if covers.Before(beforeRestart) || covers.After(afterRestart) {
		t.Fatalf("after restart: covers_from=%v, want within [%v, %v]", covers, beforeRestart, afterRestart)
	}
	if !covers.After(activatedAt) {
		t.Fatalf("after restart: covers_from=%v is not after trial activated_at=%v", covers, activatedAt)
	}

	// A post-restart request appears in totals while coverage still starts at restart.
	second.Observations().Record(audit.Event{
		RequestID: "after-restart", Time: time.Now().UTC(), Decision: "forwarded", Status: http.StatusOK,
	})
	total, covers2, complete, prev := readTraffic()
	if total != 1 || complete || prev != nil || !covers2.Equal(covers) {
		t.Fatalf("after post-restart request: total=%d covers=%v complete=%t previous=%+v", total, covers2, complete, prev)
	}
}
