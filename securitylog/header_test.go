// The header reader's limits: the size bound that the caller gives, the
// error that names a missing field, and an Order other than the two named
// ones.

package securitylog_test

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const described = "first=2026-12-20T09:15:04Z last=2026-12-20T09:20:00Z sha256=ab bytes="

func TestParseCommentLimit(t *testing.T) {
	t.Parallel()
	if h, err := securitylog.ParseComment(described+"100", 100); err != nil || h.Bytes != 100 {
		t.Fatalf("size at the limit: %+v, %v", h, err)
	}
	_, err := securitylog.ParseComment(described+"101", 100)
	if e, ok := errors.AsType[securitylog.SizeError](err); !ok || e.Limit != 100 {
		t.Fatalf("size past the limit: %v, want SizeError{100}", err)
	}
}

func TestParseCommentNamesMissingField(t *testing.T) {
	t.Parallel()
	for _, field := range []string{"first", "last", "sha256", "bytes"} {
		var kept []string
		for part := range strings.FieldsSeq(described + "7") {
			if !strings.HasPrefix(part, field+"=") {
				kept = append(kept, part)
			}
		}
		h, err := securitylog.ParseComment(strings.Join(kept, " "), 100)
		if e, ok := errors.AsType[securitylog.FieldError](err); !ok || e.Field != field || h != (securitylog.Header{}) {
			t.Errorf("without %s: %+v, %v, want FieldError{%s} and no header", field, h, err, field)
		}
	}
	if _, err := securitylog.ParseComment("first=noon "+described[len("first=2026-12-20T09:15:04Z "):]+"7", 100); !errors.Is(err, securitylog.ErrFirstTime) {
		t.Errorf("unreadable first time: %v, want ErrFirstTime", err)
	}
}

func TestParseCommentLargestLimit(t *testing.T) {
	t.Parallel()
	h, err := securitylog.ParseComment(described+"9223372036854775807", math.MaxInt64)
	if err != nil || h.Bytes != math.MaxInt64 {
		t.Fatalf("the largest size at the largest limit: %+v, %v", h, err)
	}
}

func TestOrderRefusesUnknown(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		a, b securitylog.File
	}{
		{"numbered", securitylog.File{Number: 1}, securitylog.File{Number: 2}},
		{"timed", securitylog.File{Rotated: at}, securitylog.File{Rotated: at.Add(time.Second)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("an unnamed Order compared two %s files", tc.name)
				}
			}()
			var unnamed securitylog.Order
			unnamed.Compare(tc.a, tc.b)
		})
	}
}
