// Security log searches started again while audited files move under them.

package monitor

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// SearchLog searches the security log files as Search does, from a listing
// of the active and archive paths. When the active file rotates between the
// listing and the scan, or a listed file is gone when the scan opens it,
// records are in no list and the answer would look complete, so the search
// starts again. Every round shares the one scan budget. Files still moving
// after maxListings tries end the search with errRotating.
func SearchLog(ctx context.Context, active, archive string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	return searchLog(ctx, active, func() (files, missing []string, unlisted bool, err error) {
		return LogFiles(active, archive)
	}, start, query, limit, scan)
}

// plainName is the name of a log file without the suffix of its compressed form.
func plainName(path string) string {
	return strings.TrimSuffix(filepath.Base(path), securitylog.PackedSuffix)
}

// searchLog repeats list and Search while the active file's first-record ID
// changes during a round or a listed file is gone when the scan opens it. The
// rounds share the scan bytes, and no round starts without any left. A name
// that vanished and that the last listing does not hold is missing. An absent
// active file starts no new round and is missing too. A repeated round whose
// cursor did not move ends the search with errRotating.
func searchLog(ctx context.Context, active string, list func() (files, missing []string, unlisted bool, err error), start *Cursor, query Query, limit int, scan int64) (Result, error) {
	// An active file not yet created compares as the empty ID.
	id := func() (string, error) {
		head, err := firstRecord(active)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return head.ID, err
	}
	var gone []string
	for round := range maxListings {
		before, err := id()
		if err != nil {
			return Result{}, err
		}
		files, missing, unlisted, err := list()
		if err != nil {
			return Result{}, err
		}
		result, err := Search(ctx, files, start, query, limit, scan)
		scan -= result.Read
		if ctx.Err() != nil {
			// A damaged file is reported even when the client has gone.
			return result, cmp.Or(err, ctx.Err())
		}
		after, readErr := id()
		if readErr != nil {
			return Result{}, readErr
		}
		if before != after || slices.ContainsFunc(result.Missing, func(name string) bool { return name != filepath.Base(active) }) {
			if scan <= 0 {
				return Result{}, errRotating
			}
			gone = append(gone, result.Missing...)
			continue
		}
		if round > 0 && start != nil && result.Next != nil && start.First == result.Next.First && start.Offset == result.Next.Offset {
			return Result{}, errRotating
		}
		for _, name := range gone {
			listed := slices.ContainsFunc(files, func(path string) bool { return plainName(path) == plainName(name) })
			if !listed && !slices.Contains(missing, plainName(name)) {
				missing = append(missing, plainName(name))
			}
		}
		result.Missing = append(missing, result.Missing...)
		result.Unlisted = unlisted
		return result, err
	}
	return Result{}, errRotating
}
