// Security log searches: the files of one moment, then the scan.

package monitor

import (
	"context"
	"errors"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// SearchLog reads the files of log newest first from start, at most scan
// bytes of at most maxHeld files, until limit records match. The files are
// those of one snapshot, held open, so the log may rotate, archive and evict
// during the scan. When the log evicts for disk pressure, the search closes
// the files it has not reached and stops before the next one. The cursor names
// a file that is still there, and Missing the files that identify finds gone,
// before the scan or after it; Result.Stale says when neither could be checked
// after the scan. Only the final record of each request (request.rejected,
// request.forwarded or request.outcome_unknown) is read, as the live views do.
// A line still being written at the end of the active file is skipped.
// The search stops with ctx's error when ctx ends, such as when the client
// that asked has gone.
func SearchLog(ctx context.Context, log *audit.AuditLog, start *Cursor, query Query, limit int, scan int64) (result Result, err error) {
	h := &held{}
	stop := func() {}
	var missing []string
	var unlisted bool
	if err := log.Snapshot(func(s audit.Snapshot) (err error) {
		unlisted = s.Unlisted != nil
		h.files, missing, err = hold(s, start, scan)
		h.listed = s.Files
		if err == nil {
			stop = s.OnPressure(h.release)
		}
		return err
	}); err != nil {
		return Result{}, err
	}
	defer func() {
		stop()
		err = errors.Join(err, h.err, closeFiles(h.files))
	}()
	result, err = search(ctx, h, start, query, limit, scan)
	result.Missing, result.Unlisted = missing, unlisted
	if err != nil || result.Next == nil {
		return result, err
	}
	result.Stale = h.renewed(log, &result)
	return result, nil
}
