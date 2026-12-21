// The description that a packed file carries in its gzip header comment:
// the first and last record times, the SHA-256 and the size of the original
// file. Both logs write it when they pack a file and read it back to
// describe a packed file without unpacking it.

package securitylog

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Header describes the original file that a packed file holds.
type Header struct {
	First, Last time.Time
	Digest      string // hex SHA-256 of the original content
	Bytes       int64  // the original's size
}

// Comment is the gzip header comment that describes h.
func (h Header) Comment() string {
	return fmt.Sprintf("first=%s last=%s sha256=%s bytes=%d", h.First.Format(time.RFC3339Nano), h.Last.Format(time.RFC3339Nano), h.Digest, h.Bytes)
}

// The errors ParseComment returns for a time field that does not parse.
var (
	ErrFirstTime = errors.New("invalid first time in its gzip header")
	ErrLastTime  = errors.New("invalid last time in its gzip header")
)

// SizeError refuses a size that is not a number from 0 to Limit.
type SizeError struct{ Limit int64 }

func (e SizeError) Error() string {
	return fmt.Sprintf("the size in its gzip header is not 0 to %d bytes", e.Limit)
}

// FieldError names a field that the comment lacks.
type FieldError struct{ Field string }

func (e FieldError) Error() string { return "missing " + e.Field + " in its gzip header" }

// ParseComment reads a comment that Header.Comment wrote. It requires
// first, last, a non-empty sha256 and bytes, refuses a size above limit, and
// ignores fields it does not know.
func ParseComment(comment string, limit int64) (Header, error) {
	var h Header
	var hasFirst, hasLast, hasBytes bool
	for field := range strings.FieldsSeq(comment) {
		key, value, _ := strings.Cut(field, "=")
		switch key {
		case "first":
			hasFirst = true
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return Header{}, ErrFirstTime
			}
			h.First = at
		case "last":
			hasLast = true
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return Header{}, ErrLastTime
			}
			h.Last = at
		case "sha256":
			h.Digest = value
		case "bytes":
			hasBytes = true
			size, err := strconv.ParseInt(value, 10, 64)
			if err != nil || size < 0 || size > limit {
				return Header{}, SizeError{Limit: limit}
			}
			h.Bytes = size
		}
	}
	if err := missing(hasFirst, hasLast, h.Digest != "", hasBytes); err != nil {
		return Header{}, err
	}
	return h, nil
}

// missing names the first required field that the comment lacks, or nil.
func missing(first, last, digest, size bool) error {
	switch {
	case !first:
		return FieldError{Field: "first"}
	case !last:
		return FieldError{Field: "last"}
	case !digest:
		return FieldError{Field: "sha256"}
	case !size:
		return FieldError{Field: "bytes"}
	}
	return nil
}
