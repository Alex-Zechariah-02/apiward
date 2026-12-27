// One rotated file's way out of the log folder: a copy, or a compressed file beside
// it, then its synced audit.archived record, and only then the deletion of the
// original. The archiver (archive.go) gives each file its turn; recorded.go keeps
// what a pass did not finish.

package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/Alex-Zechariah-02/apiward/internal/fault"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// archive gives f its turn and returns an error only when the pass must end.
func (r *archiver) archive(f securitylog.File) error {
	p, rests, err := r.begin(f)
	if rests {
		return nil
	}
	if err == nil {
		err = r.attempt(f, p)
	}
	return r.decide(f, p, err)
}

// attempt takes f as far as it can go: a copy, its receipt, then the deletion of
// f. No step reads or writes while f cannot be deleted, so a file that somebody
// holds costs no receipt at any start.
func (r *archiver) attempt(f securitylog.File, p *recorded) error {
	if err := r.log.checkOwner(); err != nil {
		return err
	}
	if p.state == fileRecorded && r.copied(p) {
		if done, err := r.retry(f, p); done || err != nil {
			return err
		}
	}
	// Only a file that changes its form can stay in the log folder.
	moves := f.Packed || r.plain
	var e placed
	where := placeLive
	if r.takes(moves) {
		var copied bool
		var err error
		e, copied, err = r.deliver(f)
		switch {
		case copied:
			where = placeArchive
			r.works()
		case err == nil, errors.Is(err, errArchiveFull), errors.Is(err, errNameTaken) && !moves:
		default:
			return fmt.Errorf("%w: %w", errStore, err)
		}
	}
	if where == placeLive {
		if moves {
			return nil
		}
		if err := deletable(f); err != nil {
			return err
		}
		var err error
		e, err = pack(r.ctx, f.Path(), r.live, unboundedArchive)
		if err != nil {
			return err
		}
	}
	// The file can have been opened while it was copied.
	if err := securitylog.Deletable(f.Path()); err != nil {
		return fmt.Errorf("%w: %w", errUndeleted, err)
	}
	e.Kind, e.File, e.Target = KindArchived, f.Plain(), where
	if err := r.record(e.Event); err != nil {
		return fmt.Errorf("%w: %w", errReceipt, err)
	}
	p.state, p.copy, p.stored, p.archived, p.digest = fileRecorded, r.copyName(f), e.file, where == placeArchive, e.Digest
	fault.CrashPoint("audit-archive-before-delete")
	return r.release(f, p)
}

// record writes e through the writer and waits until it is synced. The
// wait is not cancelled by quit: a record the writer already took is
// written, so the deletion it announces must follow.
func (r *archiver) record(e Event) error {
	ctx, cancel := context.WithTimeout(context.Background(), recordWait)
	defer cancel()
	return r.log.commitReceipt(ctx, e)
}
