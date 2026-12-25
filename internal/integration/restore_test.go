// Historical restore and restore refusals.

package integration

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Alex-Zechariah-02/apiward/internal/gatewaytest"
	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// Restoring an older backup over a newer database of the same
// installation is a declared historical recovery. The newer database is kept
// aside, nothing restored is trusted, and nothing is admitted until an
// enrolled administrator confirms a deny-all recovery base.
func TestHistoricalRestore(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	e.Start(gatewaytest.Binaries.Plain)
	harness := e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	code, staged, body := e.Stage(harness, denyAllPolicy(e), `"r1"`, "candidate-before-backup")
	if code != http.StatusCreated {
		t.Fatalf("staging: %d %s", code, body)
	}
	e.Stop()
	older := filepath.Join(e.Dir, "older.db")
	writeBackup(e, older)

	// Newer state: alice is removed after the backup.
	e.Start(gatewaytest.Binaries.Plain)
	harness = e.MustLogin(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword)
	confirmPolicy(e, harness, withoutRole(e.ProtectedPolicy(), "WRITER"), 1, "remove-writer-later")
	e.Stop()

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "restore", "--backup", older)
	if code != 0 {
		t.Fatalf("restore exited %d: %s", code, out)
	}
	replaced, err := filepath.Glob(e.Database + ".replaced-*")
	if err != nil {
		t.Fatal(err)
	}
	if len(replaced) != 1 {
		t.Fatalf("replaced databases %v", replaced)
	}
	newerHash := gatewaytest.FileSHA256(t, replaced[0])
	if n := gatewaytest.QueryInt(t, replaced[0], `SELECT COUNT(*) FROM revision`); n != 2 {
		t.Fatalf("the kept newer database holds %d revisions", n)
	}
	for _, companion := range []string{e.Database + "-wal", e.Database + "-shm", e.Database + ".restore"} {
		if _, err := os.Stat(companion); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s remains after the restore: %v", companion, err)
		}
	}
	if status := gatewaytest.QueryString(t, e.Database, `SELECT status FROM candidate WHERE id = ?`, staged.Candidate.ID); status != "quarantined" {
		t.Fatalf("restored candidate status %q", status)
	}

	e.Start(gatewaytest.Binaries.Plain)
	aliceToken := gatewaytest.Issuer.TokenFor(t, "alice")
	if health := e.Health(); health != store.ModeRecovery {
		t.Fatalf("health %q", health)
	}
	// alice is active with WRITER in the restored policy, yet not admitted.
	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken); code != http.StatusServiceUnavailable {
		t.Fatalf("restored subject during recovery: %d", code)
	}
	if _, code := e.Login(gatewaytest.HarnessAdmin, gatewaytest.HarnessPassword); code != http.StatusUnauthorized {
		t.Fatalf("restored administrator during recovery: %d", code)
	}

	root := recoverAdministrator(e)
	if code, outcome := establish(e, root, "/admin/recovery-base", staged.Candidate.ID, staged.Candidate.Checksum); code != http.StatusConflict || outcome.Reason != "CANDIDATE_UNAVAILABLE" {
		t.Fatalf("recovery base from a quarantined candidate: %d %+v", code, outcome)
	}
	if code, outcome := establish(e, root, "/admin/genesis", staged.Candidate.ID, staged.Candidate.Checksum); code != http.StatusConflict || outcome.Reason != "INVALID_STATE" {
		t.Fatalf("genesis during recovery: %d %+v", code, outcome)
	}
	code, body, _ = e.As(root, http.MethodPut, "/admin/blocked-accounts/carol", `{"reason":"test containment"}`, "If-Match", `"r1"`, "Idempotency-Key", "membership-in-recovery")
	blocked := fromJSON[store.BlockedAccount](t, body)
	if code != http.StatusOK || blocked.Subject != "carol" || blocked.Reason != "test containment" {
		t.Fatalf("independent containment during recovery: %d %s", code, body)
	}
	code, body, _ = e.As(root, http.MethodGet, "/admin/blocked-accounts", "")
	list := fromJSON[struct {
		Items []store.BlockedAccount `json:"items"`
	}](t, body)
	if code != http.StatusOK || len(list.Items) != 1 || list.Items[0].Subject != "carol" || list.Items[0].Reason != "test containment" {
		t.Fatalf("blocked accounts stored during recovery: %d %s", code, body)
	}
	establishRecoveryBase(e, root)
	if health := e.Health(); health != store.ModeNormal {
		t.Fatalf("health after the recovery base %q", health)
	}
	if code, _ := e.Request(http.MethodPost, "/a/item", "application/json", `{"n":1}`, "Authorization", "Bearer "+aliceToken); code != http.StatusForbidden {
		t.Fatalf("restored subject after the recovery base: %d", code)
	}
	e.AssertReceipts(0, 0, 0)
	kinds := map[string]bool{}
	for _, entry := range historyItems(e, root) {
		kinds[entry.Kind] = true
	}
	if !kinds["operator.restore"] || !kinds["recovery_base"] || !kinds["admin.enrol"] {
		t.Fatalf("history kinds %v", kinds)
	}
	e.Stop()
	if gatewaytest.FileSHA256(t, replaced[0]) != newerHash {
		t.Fatal("the kept newer database changed")
	}
}

// A restore brings the blocked lists back as the backup has them, and names
// each block made after it.
func TestRestoreNamesLaterBlocks(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	older := filepath.Join(e.Dir, "older.db")
	writeBackup(e, older)
	e.Start(gatewaytest.Binaries.Plain)
	for path, key := range map[string]string{
		"/admin/blocked-accounts/alice":              "block-later-account",
		"/admin/blocked-addresses/198.51.100.0%2F24": "block-later-address",
	} {
		if code, body, _ := e.HarnessCall(http.MethodPut, path, `{"reason":"after the backup"}`, "Idempotency-Key", key); code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, body)
		}
	}
	e.Stop()

	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "restore", "--backup", older)
	if code != 0 {
		t.Fatalf("restore exited %d: %s", code, out)
	}
	for _, want := range []string{`account "alice"`, "address range 198.51.100.0/24"} {
		if !strings.Contains(out, want) {
			t.Errorf("the restore does not name %s:\n%s", want, out)
		}
	}
	if n := gatewaytest.QueryInt(t, e.Database, `SELECT (SELECT COUNT(*) FROM blocked_account) + (SELECT COUNT(*) FROM blocked_address)`); n != 0 {
		t.Errorf("the restore carried %d blocks over", n)
	}
}

// Invalid backups and unsafe restores are refused and the live
// database is left exactly as it was.
func TestRestoreRefusals(t *testing.T) {
	t.Parallel()
	e := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, e.Database, e.ProtectedPolicy(), gatewaytest.SeedOptions{})
	good := filepath.Join(e.Dir, "good.db")
	writeBackup(e, good)
	goodData, err := os.ReadFile(good)
	if err != nil {
		t.Fatal(err)
	}
	goodManifest, err := os.ReadFile(manifestOf(good))
	if err != nil {
		t.Fatal(err)
	}

	// Each case builds a backup file and its manifest.
	write := func(name string, data []byte, manifest []byte) string {
		path := filepath.Join(e.Dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if manifest != nil {
			if err := os.WriteFile(manifestOf(path), manifest, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	// seal writes a manifest that matches the file, with an optional change,
	// so only the database checks can refuse the file.
	seal := func(path string, change func(*manifestFile)) string {
		m := fromJSON[manifestFile](t, string(goodManifest))
		m.SHA256 = gatewaytest.FileSHA256(t, path)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		m.Bytes = info.Size()
		if change != nil {
			change(&m)
		}
		if err := os.WriteFile(manifestOf(path), gatewaytest.MustJSON(m), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	alter := func(name string, statement string) string {
		path := write(name, goodData, nil)
		db := gatewaytest.Inspect(t, path)
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
		db.Close()
		return seal(path, nil)
	}

	flipped := append([]byte(nil), goodData...)
	flipped[len(flipped)/2] ^= 0xff
	foreign := gatewaytest.NewEnv(t)
	gatewaytest.Seed(t, foreign.Database, foreign.ProtectedPolicy(), gatewaytest.SeedOptions{})
	otherInstallation := filepath.Join(foreign.Dir, "foreign.db")
	writeBackup(foreign, otherInstallation)

	cases := []struct {
		name, backup, refusal string
	}{
		{"flipped byte", write("flipped.db", flipped, goodManifest), "does not match its manifest"},
		{"truncated", write("truncated.db", goodData[:len(goodData)/2], goodManifest), "does not match its manifest"},
		{"missing manifest", write("bare.db", goodData, nil), "reading the backup manifest"},
		{"not a manifest", write("odd.db", goodData, []byte(`{"format":"other"}`)), "not a gateway backup manifest"},
		{"manifest with another schema version", seal(write("future.db", goodData, nil), func(m *manifestFile) { m.SchemaVersion = store.DatabaseVersion + 1 }), fmt.Sprintf("schema version %d", store.DatabaseVersion+1)},
		{"database with another schema version", alter("version.db", fmt.Sprintf(`PRAGMA user_version = %d`, store.DatabaseVersion+1)), fmt.Sprintf("schema version %d", store.DatabaseVersion+1)},
		{"altered schema", alter("altered.db", `CREATE INDEX extra ON revision (actor)`), "schema differs"},
		{"another installation", otherInstallation, "belongs to installation"},
		{"the live database itself", e.Database, "cannot be the live database"},
	}

	liveHash := gatewaytest.FileSHA256(t, e.Database)
	for _, tc := range cases {
		out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "restore", "--backup", tc.backup)
		if code == 0 || !strings.Contains(out, tc.refusal) {
			t.Errorf("%s: exit %d: %s", tc.name, code, out)
		}
		if gatewaytest.FileSHA256(t, e.Database) != liveHash {
			t.Fatalf("%s changed the live database", tc.name)
		}
	}

	// A live database whose authority does not load is still checked: its
	// installation is read directly, so another installation's backup is
	// refused.
	broken := gatewaytest.Inspect(t, foreign.Database)
	if _, err := broken.Exec(`DELETE FROM base`); err != nil {
		t.Fatal(err)
	}
	broken.Close()
	if out, code := foreign.RunOperator(gatewaytest.Binaries.Plain, nil, "restore", "--backup", good); code == 0 || !strings.Contains(out, "belongs to installation") {
		t.Errorf("restore over an unloadable live database: exit %d: %s", code, out)
	}

	// A running gateway's database is never replaced.
	e.Start(gatewaytest.Binaries.Plain)
	out, code := e.RunOperator(gatewaytest.Binaries.Plain, nil, "restore", "--backup", good)
	if code == 0 || !strings.Contains(out, "held by another gateway process") {
		t.Errorf("restore beside a running gateway: %d %s", code, out)
	}
	if e.Health() != store.ModeNormal {
		t.Fatal("the refused restore changed the running gateway")
	}
	e.Stop()
	if mode := gatewaytest.QueryString(t, e.Database, `SELECT mode FROM deployment`); mode != store.ModeNormal {
		t.Fatalf("live mode %q after the refusals", mode)
	}
	leftovers, err := filepath.Glob(e.Database + ".re*")
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("refused restores left files: %v", leftovers)
	}
}
