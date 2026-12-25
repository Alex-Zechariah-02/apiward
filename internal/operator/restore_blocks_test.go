// Restore's report on the blocked lists: which blocks it names, its bound, and
// what it says when the replaced database cannot answer.

package operator

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func blockAccount(t *testing.T, path, subject string) {
	t.Helper()
	execFixture(t, path, `INSERT INTO blocked_account (subject, reason, blocked_by, blocked_at) VALUES (?, 'leaked token', 'root', 1)`, subject)
}

// blockAddress blocks a range until expires; the zero time is no expiry.
func blockAddress(t *testing.T, path, cidr string, expires time.Time) {
	t.Helper()
	var until any
	if !expires.IsZero() {
		until = expires.UnixMilli()
	}
	execFixture(t, path, `INSERT INTO blocked_address (cidr, reason, blocked_by, blocked_at, expires_at) VALUES (?, 'scan', 'root', 1, ?)`, cidr, until)
}

// blockPair returns the replaced and the restored database of a restore.
func blockPair(t *testing.T) (retired, live string) {
	t.Helper()
	dir := t.TempDir()
	retired, live = filepath.Join(dir, "live.db.replaced-1"), filepath.Join(dir, "live.db")
	installDatabase(t, retired)
	installDatabase(t, live)
	return retired, live
}

func TestLostBlocksNamesTheDifference(t *testing.T) {
	t.Parallel()
	retired, live := blockPair(t)
	now := time.Now()
	hour, day := now.Add(time.Hour), now.Add(24*time.Hour)
	for _, path := range []string{retired, live} {
		blockAccount(t, path, "in-both")
		blockAddress(t, path, "192.0.2.0/24", hour)
	}
	blockAccount(t, retired, "later-account")
	blockAccount(t, live, "unblocked-since")
	blockAddress(t, retired, "198.51.100.0/24", time.Time{})
	blockAddress(t, retired, "203.0.113.1/32", now.Add(-time.Hour))
	blockAddress(t, retired, "203.0.113.2/32", day)
	blockAddress(t, live, "203.0.113.2/32", hour)
	blockAddress(t, retired, "203.0.113.3/32", time.Time{})
	blockAddress(t, live, "203.0.113.3/32", hour)
	blockAddress(t, retired, "203.0.113.4/32", hour)
	blockAddress(t, live, "203.0.113.4/32", time.Time{})

	text := lostBlocks(t.Context(), retired, live, now)
	for _, want := range []string{
		"1 accounts, 3 address ranges",
		`account "later-account", reason "leaked token"`,
		`address range 198.51.100.0/24, until unblocked, reason "scan"`,
		"address range 203.0.113.2/32, until " + day.UTC().Format(time.RFC3339),
		"address range 203.0.113.3/32, until unblocked",
		blockAdvice,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	for _, other := range []string{"in-both", "unblocked-since", "192.0.2.0/24", "203.0.113.1/32", "203.0.113.4/32"} {
		if strings.Contains(text, other) {
			t.Errorf("the report names %s, whose block is not lost:\n%s", other, text)
		}
	}
}

func TestLostBlocksIsBounded(t *testing.T) {
	t.Parallel()
	retired, live := blockPair(t)
	const more = 3
	for i := range maxNamedBlocks + more {
		blockAccount(t, retired, fmt.Sprintf("account-%02d", i))
	}
	text := lostBlocks(t.Context(), retired, live, time.Now())
	if named := strings.Count(text, "  account \"account-"); named != maxNamedBlocks {
		t.Errorf("%d accounts named, want %d", named, maxNamedBlocks)
	}
	if want := fmt.Sprintf("and %d more in the table blocked_account", more); !strings.Contains(text, want) {
		t.Errorf("the report lacks %q:\n%s", want, text)
	}
}

// A replaced database that cannot answer never reads as "nothing was lost".
func TestLostBlocksWithoutAnswer(t *testing.T) {
	t.Parallel()
	retired, live := blockPair(t)
	damaged := filepath.Join(filepath.Dir(live), "damaged.db")
	if err := os.WriteFile(damaged, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"no replaced database": "", "unreadable": damaged} {
		text := lostBlocks(t.Context(), path, live, time.Now())
		if !strings.Contains(text, "made after the backup are lost") || !strings.Contains(text, blockAdvice) {
			t.Errorf("%s: %s", name, text)
		}
	}
	// A repeated restore replaces the first one's copy.
	execFixture(t, retired, `UPDATE deployment SET mode = ?, recovery_episode = ?`, store.ModeRecovery, strings.Repeat("b", 32))
	if text := lostBlocks(t.Context(), retired, live, time.Now()); !strings.Contains(text, "itself a restored copy") || !strings.Contains(text, live+".replaced-*") {
		t.Errorf("a replaced restored copy: %s", text)
	}
}
