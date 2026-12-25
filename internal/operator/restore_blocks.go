// Restore's report on the blocked accounts and addresses: a restore puts both
// lists back as the backup has them, so the command names each block that only
// the database it replaced holds. It changes neither list.

package operator

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

// maxNamedBlocks bounds the blocks named from each list: a list can hold
// thousands, and the kept database has them all.
const maxNamedBlocks = 20

const blockAdvice = "after the enrolment, and before a policy admits requests, compare both blocked lists with your own records and block again each entry that must stay blocked\n"

// blockLists are the two blocked lists of one database and its mode.
type blockLists struct {
	accounts  store.BlockedAccounts
	addresses store.BlockedAddresses
	mode      string
}

// lostBlocks describes the blocks in force at now that the replaced database,
// kept as retired, holds and the restored one at live does not. Without a
// replaced database it can read, it says that later blocks are lost.
func lostBlocks(ctx context.Context, retired, live string, now time.Time) string {
	earlier := "blocks made after the backup can also be in a database that an earlier restore kept as " + live + ".replaced-*\n"
	if retired == "" {
		return "warning: there was no database to replace, so blocks of accounts and addresses made after the backup are lost and cannot be named here\n" + earlier + blockAdvice
	}
	before, err := readBlocks(ctx, retired)
	if err != nil {
		return fmt.Sprintf("warning: the blocked lists of the replaced database cannot be read (%v), so blocks of accounts and addresses made after the backup are lost and cannot be named here\n", err) + blockAdvice
	}
	after, err := readBlocks(ctx, live)
	if err != nil {
		return fmt.Sprintf("warning: the blocked lists of the restored database cannot be read (%v), so blocks made after the backup cannot be named here\n", err) + blockAdvice
	}

	accounts := lostAccounts(before.accounts, after.accounts)
	addresses := lostAddresses(before.addresses.Active(now), after.addresses)
	var text strings.Builder
	if len(accounts)+len(addresses) == 0 {
		text.WriteString("every block in force in the replaced database is also in the restored one\n")
	} else {
		fmt.Fprintf(&text, "warning: blocks of the replaced database %s that the restored one lacks or ends earlier: %d accounts, %d address ranges\n", retired, len(accounts), len(addresses))
		nameBlocks(&text, accounts, "blocked_account")
		nameBlocks(&text, addresses, "blocked_address")
	}
	// A repeated restore replaces the copy the first one put in place, which
	// had already lost the later blocks.
	if before.mode == store.ModeRecovery {
		text.WriteString("the replaced database was itself a restored copy: " + earlier)
	}
	text.WriteString(blockAdvice)
	return text.String()
}

// nameBlocks writes the first blocks of one list and how many more its table
// in the kept database holds.
func nameBlocks(text *strings.Builder, lost []string, table string) {
	slices.Sort(lost)
	for _, block := range lost[:min(len(lost), maxNamedBlocks)] {
		text.WriteString("  " + block + "\n")
	}
	if more := len(lost) - maxNamedBlocks; more > 0 {
		fmt.Fprintf(text, "  and %d more in the table %s of the kept database\n", more, table)
	}
}

func lostAccounts(before, after store.BlockedAccounts) (lost []string) {
	for entry := range before.All() {
		if _, kept := after.Find(entry.Subject); !kept {
			lost = append(lost, fmt.Sprintf("account %q, reason %q", entry.Subject, entry.Reason))
		}
	}
	return lost
}

func lostAddresses(before, after store.BlockedAddresses) (lost []string) {
	for entry := range before.All() {
		kept, found := after.Find(entry.Range)
		if found && !endsEarlier(kept.ExpiresAt, entry.ExpiresAt) {
			continue
		}
		until := "until unblocked"
		if entry.ExpiresAt != nil {
			until = "until " + entry.ExpiresAt.Format(time.RFC3339)
		}
		lost = append(lost, fmt.Sprintf("address range %s, %s, reason %q", entry.Range, until, entry.Reason))
	}
	return lost
}

// endsEarlier reports whether a block with expiry a ends before one with
// expiry b; nil is no expiry.
func endsEarlier(a, b *time.Time) bool {
	return a != nil && (b == nil || a.Before(*b))
}

func readBlocks(ctx context.Context, path string) (lists blockLists, err error) {
	db, err := openStill(path)
	if err != nil {
		return blockLists{}, err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	if err := db.QueryRowContext(ctx, "SELECT mode FROM deployment WHERE id = 1").Scan(&lists.mode); err != nil {
		return blockLists{}, err
	}
	s := store.Adopt(db)
	if lists.accounts, err = s.BlockedAccounts(ctx); err != nil {
		return blockLists{}, err
	}
	lists.addresses, err = s.BlockedAddresses(ctx)
	return lists, err
}

// openStill opens a database that nothing writes, without locks or companion
// files: the deployment lock is held, and a restore refuses a live database
// with companion files.
func openStill(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", store.DatabaseURI(path)+"?mode=ro&immutable=1")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}
