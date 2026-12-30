// Opening the log's rotated files for one operation. The archive folder's disk can
// change after a listing, so its files are opened in a folder that is checked and
// then stays open: a file of another disk never passes for one of the log's.

package audit

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// Opener opens the log's rotated files for one operation, which closes it: from
// the first archived file on, the archive folder stays open. Use it from one
// goroutine.
type Opener struct {
	own  *securitylog.Archive
	root *os.Root
	err  error // why the archive folder did not open: one operation tries once
}

// Opener opens the files that a Snapshot lists. A log that is not open lists none, and
// its archive folder is not known yet.
func (a *AuditLog) Opener() *Opener {
	if a.unopened() {
		return &Opener{err: errNotOpen}
	}
	if a.archive == nil {
		return &Opener{}
	}
	return &Opener{own: a.archive.own}
}

// Open opens f for reading at offsets. The error wraps securitylog.ErrAway when f
// is archived and the archive folder does not prove to be the log's own.
func (o *Opener) Open(f securitylog.File) (LogReader, error) {
	if o.live(f) {
		return OpenLog(f.Path())
	}
	file, _, err := o.regular(f)
	if err != nil {
		return nil, err
	}
	return logOf(file, f.Packed)
}

// live reports whether f is opened by its path. A log that is not open gives no file.
func (o *Opener) live(f securitylog.File) bool {
	return !f.Archived && !errors.Is(o.err, errNotOpen)
}

// Close closes the archive folder.
func (o *Opener) Close() error {
	if o.root == nil {
		return nil
	}
	return o.root.Close()
}

// regular is Open for the file as stored.
func (o *Opener) regular(f securitylog.File) (*os.File, os.FileInfo, error) {
	if o.live(f) {
		return filecheck.OpenRegular(f.Path())
	}
	if o.root == nil && o.err == nil {
		o.root, o.err = o.own.Open()
		if o.err != nil && !errors.Is(o.err, securitylog.ErrAway) {
			o.err = fmt.Errorf("%w: %w", securitylog.ErrAway, o.err)
		}
	}
	if o.err != nil {
		return nil, nil, o.err
	}
	return filecheck.OpenIn(o.root, f.Name)
}

// describe describes f, as describeStored does.
func (o *Opener) describe(ctx context.Context, f securitylog.File) (e Event, err error) {
	file, _, err := o.regular(f)
	if err != nil {
		return Event{}, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return describeFile(ctx, file, f.Packed)
}
