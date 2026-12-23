// Security log searches started again while audited files move under them.

package monitor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// SearchLog searches the security log files as Search does, from a listing
// of the active and archive paths. When the active file rotates between the
// listing and the scan, or a listed file is gone when the scan opens it,
// records are in no list and the answer would look complete, so the search
// starts again. Every round shares the one scan budget. Files still moving
// after maxListings tries end the search with errRotating.
func SearchLog(ctx context.Context, active, archive string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	return searchLog(ctx, active, func() (files, missing []string, err error) {
		return LogFiles(active, archive)
	}, start, query, limit, scan)
}

// searchLog repeats list and Search while the active file's first-record ID
// changes during a round or a listed file is gone when the scan opens it. The
// rounds share the scan bytes. An absent active file starts no new round: its
// name joins the missing names of the last listing.
func searchLog(ctx context.Context, active string, list func() (files, missing []string, err error), start *Cursor, query Query, limit int, scan int64) (Result, error) {
	// An active file not yet created compares as the empty ID.
	id := func() (string, error) {
		head, err := firstRecord(active)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return head.ID, err
	}
	for range maxListings {
		before, err := id()
		if err != nil {
			return Result{}, err
		}
		files, missing, err := list()
		if err != nil {
			return Result{}, err
		}
		result, err := Search(ctx, files, start, query, limit, scan)
		scan -= result.Read
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		after, readErr := id()
		if readErr != nil {
			return Result{}, readErr
		}
		if before != after || slices.ContainsFunc(result.Missing, func(name string) bool { return name != filepath.Base(active) }) {
			continue
		}
		result.Missing = append(missing, result.Missing...)
		return result, err
	}
	return Result{}, errRotating
}
