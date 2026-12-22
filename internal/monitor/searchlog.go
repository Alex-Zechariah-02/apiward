// Security log searches started again while rotation renames the active file.

package monitor

import (
	"context"
	"errors"
	"os"
	"slices"
)

// SearchLog searches the security log files as Search does, from a listing
// of the active and archive paths. When the active file rotates between the
// listing and the scan, its renamed records are in no list and the answer
// would look complete, so the search starts again. Files still moving after
// maxListings tries end the search with errRotating.
func SearchLog(ctx context.Context, active, archive string, start *Cursor, query Query, limit int, scan int64) (Result, error) {
	return searchLog(ctx, active, func() (files, missing []string, err error) {
		return LogFiles(active, archive)
	}, start, query, limit, scan)
}

// searchLog repeats list and Search while the active file's first-record ID
// changes during a round: a changed ID means rotation renamed a file the
// listing described. Each name list reports as missing joins Result.Missing
// once, before the names Search found.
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
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		after, readErr := id()
		if readErr != nil {
			return Result{}, readErr
		}
		if before != after {
			continue
		}
		for _, name := range result.Missing {
			if !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
		}
		result.Missing = missing
		return result, err
	}
	return Result{}, errRotating
}
