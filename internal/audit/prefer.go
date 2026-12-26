// Which of two files of one plain name a reader gets. The names, headers and ends
// that a listing compares do not show damage in between; the archiver, which read
// the files, tells the listings of a running log, and a listing without an
// archiver reads each compressed pair once.

package audit

import (
	"context"
	"errors"
	"os"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// tell gives the readers the damaged files of the log folder beside which the
// archive holds a whole file of their name.
func (r *archiver) tell() {
	known := map[string]bool{}
	for name, p := range r.recorded {
		if p.replaced || p.state == fileSpare || p.state == fileUnproven {
			known[name] = true
		}
	}
	r.known.Store(&known)
}

// judge reads each compressed pair in found once, before any file has its turn: one
// that is held open, or that a pass does not reach, may be damaged too.
func (r *archiver) judge(found Listing) {
	for _, f := range found.Files {
		if f.Archived || !f.Packed {
			continue
		}
		p, _, err := r.begin(f)
		if err != nil || p.judged {
			continue
		}
		replaced := outdone(r.ctx, found, f)
		if r.ctx.Err() != nil {
			return
		}
		p.judged, p.replaced = true, replaced
	}
	r.tell()
}

// prefer corrects found by the names in known, damaged files of the log folder: the
// whole archived file takes the place of such a file, which goes to Hidden. What is
// known can be older than found, so the headers of this moment decide: two that
// agree prove the copy, and a live file whose header can be read and differs stays
// listed. A plain file has no header, so no copy ever takes its place, and copies
// told by their ends are listed once.
func prefer(ctx context.Context, found Listing, known map[string]bool) Listing {
	for name := range known {
		at := slices.IndexFunc(found.Files, func(f securitylog.File) bool { return f.Name == name && !f.Archived })
		if at < 0 {
			continue
		}
		file := found.Files[at]
		archived := func(f securitylog.File) bool { return f.Archived && f.Plain() == file.Plain() }
		if left := slices.IndexFunc(found.Copies, archived); left >= 0 {
			found.Files[at] = found.Copies[left]
			found.Copies = slices.Delete(found.Copies, left, left+1)
			found.Hidden = append(found.Hidden, file)
			continue
		}
		if !slices.ContainsFunc(found.Files, archived) {
			continue
		}
		if _, err := describeStored(ctx, file); err != nil {
			found.Files = slices.Delete(found.Files, at, at+1)
			found.Hidden = append(found.Hidden, file)
			found.Unproven = append(found.Unproven, file)
		}
	}
	return found
}

// proven is found with each compressed pair of the two folders read once, for a
// listing that no archiver helps.
func proven(ctx context.Context, found Listing) Listing {
	known := map[string]bool{}
	for _, f := range found.Files {
		if !f.Archived && f.Packed && outdone(ctx, found, f) {
			known[f.Name] = true
		}
	}
	return prefer(ctx, found, known)
}

// outdone reports whether f, a compressed file of the log folder, is damaged while
// found has a whole archived one of its name.
func outdone(ctx context.Context, found Listing, f securitylog.File) bool {
	for _, other := range slices.Concat(found.Files, found.Copies) {
		if other.Archived && other.Packed && other.Plain() == f.Plain() {
			return wholeFile(ctx, f) != nil && wholeFile(ctx, other) == nil
		}
	}
	return false
}

// wholeFile returns an error unless the listed file f is whole.
func wholeFile(ctx context.Context, f securitylog.File) error {
	root, err := os.OpenRoot(f.Dir)
	if err != nil {
		return err
	}
	_, err = whole(ctx, root, f.Name)
	return errors.Join(err, root.Close())
}
