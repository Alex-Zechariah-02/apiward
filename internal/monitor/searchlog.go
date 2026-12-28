// Security log searches: the files of one moment, read as the scan reaches them.

package monitor

import (
	"context"
	"errors"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
)

// SearchLog reads the files of log newest first from start, at most scan
// bytes of at most maxFiles files, until limit records match. The files are
// those of one snapshot. Each is opened only when the scan reaches it and
// closed when the scan leaves it, so the log may rotate, archive and evict
// during the scan: a file that moved is read where it is now, and one that was
// evicted is passed over. The cursor names a file that is still there.
// Missing names the files found gone between those read, and Result.Stale says
// when the files could not be checked after the scan, or the next one not read. Only the final record of
// each request (request.rejected, request.forwarded or
// request.outcome_unknown) is read, as the live views do, and only from a batch
// that counts by the rules of the log (audit.BatchReader); Result.Gap says when a
// part did not. The active file ends where it was synced at the snapshot. The
// search stops with ctx's error when ctx ends, such as when the client that asked
// has gone.
func SearchLog(ctx context.Context, log *audit.AuditLog, start *Cursor, query Query, limit int, scan int64) (result Result, err error) {
	files := log.Opener()
	defer func() { err = errors.Join(err, files.Close()) }()
	w := &walk{open: files.Open, snapshot: func(read func(audit.Snapshot) error) error { return log.Snapshot(ctx, read) }}
	result, err = w.search(ctx, start, query, limit, scan)
	if err != nil || result.Next == nil {
		return result, err
	}
	result.Stale = errors.Join(result.Stale, w.renew(&result))
	return result, nil
}
