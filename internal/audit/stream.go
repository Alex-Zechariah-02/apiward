// Reading the files of a log for one operation: a start, a lookup or a
// verification. Recovery records in newer files say which bytes of older ones
// count. So the startup sections are read first, from the newest file back, and
// then the batches, from the oldest file on.
package audit

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// source is one file of a history: a rotated one, or the first end bytes of active.
type source struct {
	file   securitylog.File
	path   string // as messages name it
	active io.ReaderAt
	end    int64
	copied bool // another form of the file before it
	// head is the first record, without its text. served reports that a batch that
	// counts holds the first event that no start writes. Both are known once
	// history.heads has read the file.
	head   Line
	served bool
}

// previous is the file that s names as rotated before it, or "".
func (s *source) previous() string {
	if s.head.Control == nil {
		return ""
	}
	return FileBefore(s.head.Kind, s.head.Control.Reason, s.head.Control.File)
}

// read gives the content of s to use. With whole, a compressed file must match its header.
func (s *source) read(o *Opener, whole bool, use func(io.Reader) error) (err error) {
	defer func() {
		if err != nil && !errors.Is(err, filecheck.ErrTooLarge) {
			err = fmt.Errorf("reading audit history %s: %w", s.path, err)
		}
	}()
	if s.active != nil {
		return use(io.NewSectionReader(s.active, 0, s.end))
	}
	file, info, err := o.regular(s.file)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	switch {
	case s.file.Packed && whole:
		damage, err := unpack(file, use)
		return errors.Join(damage, err)
	case s.file.Packed:
		zr, err := gzip.NewReader(file)
		if err != nil {
			return err
		}
		return errors.Join(use(io.LimitReader(zr, largestFile)), zr.Close())
	case info.Size() > largestFile:
		return fmt.Errorf("%w than %d bytes", filecheck.ErrTooLarge, largestFile)
	}
	end, err := endAt(file, info.Size())
	if err != nil {
		return err
	}
	return use(io.NewSectionReader(file, 0, end))
}

// history is the files of one log.
type history struct {
	files *Opener
	list  []source // oldest first
	known *Exclusions
	there map[string]bool // the plain names of the files that exist, true for those in list
}

// newHistory has no files yet. active is the path of the log's active file, "" when it is not known.
func newHistory(o *Opener, active string) *history {
	return &history{files: o, known: NewExclusions(active), there: map[string]bool{}}
}

// add notes that s exists. Without read, no operation reads it.
func (h *history) add(s source, read bool) {
	if s.path == "" {
		s.path = s.file.Path()
	}
	if read {
		h.list = append(h.list, s)
	}
	name := s.file.Plain()
	h.there[name] = h.there[name] || read
}

// place is where the file name stands in the list, or -1.
func (h *history) place(name string) int {
	return slices.IndexFunc(h.list, func(s source) bool { return s.file.Plain() == name })
}

// missing reports whether a record names the file name and it does not exist.
func (h *history) missing(name string) bool {
	_, there := h.there[name]
	return name != "" && !there
}

// heads reads the startup sections of the files before end, newest first, up to
// the first file that needs no older one, and returns its place.
func (h *history) heads(ctx context.Context, end int, older func(*source) bool) (int, error) {
	for end > 0 {
		end--
		s := &h.list[end]
		err := s.read(h.files, false, func(input io.Reader) error {
			_, err := h.known.startup(stoppable{ctx, input}, s.file.Plain(), s)
			return err
		})
		if err != nil {
			return 0, err
		}
		if !s.copied && !older(s) {
			break
		}
	}
	return end, nil
}

// scan gives visit the batches of the files from start up to end, whose heads
// were read, oldest first.
func (h *history) scan(ctx context.Context, start, end int, visit func(*source, *Batch)) error {
	var before, after Link // of a file in any of its forms
	for i := start; i < end; i++ {
		s := &h.list[i]
		if !s.copied {
			before = after
		}
		err := s.read(h.files, true, func(input io.Reader) error {
			r := NewBatchReader(stoppable{ctx, input}, s.file.Plain(), before, h.known)
			r.link = before.To(&s.head, h.there[s.previous()]) // r still knows that the run was broken
			for {
				b, err := r.Next()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					return err
				}
				visit(s, b)
			}
			if !s.copied || after.broken {
				after = r.Link()
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func (b *Batch) authoritative() bool { return b.State.Trusted() && !b.Broken }

// physical counts the lines of b, a cut one included.
func (b *Batch) physical() int {
	n := len(b.Lines)
	if b.Trailer != nil {
		return n + 1
	}
	if n == 0 || b.Lines[n-1].End < b.End {
		n++
	}
	return n
}
