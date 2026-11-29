// A refusal's linger reads nothing of the unread body when its reply could
// not be sent or its read deadline could not be set: the discard is bounded
// only by that deadline.

package pipeline

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// controlled is a response writer whose flush and read deadline fail as set.
type controlled struct {
	http.ResponseWriter
	flush, deadline error
}

func (w controlled) FlushError() error { return w.flush }

func (w controlled) SetReadDeadline(time.Time) error { return w.deadline }

// counted is a body that counts the reads made of it.
type counted struct{ reads int }

func (b *counted) Read([]byte) (int, error) {
	b.reads++
	return 0, io.EOF
}

func TestLingerReadsNothingWithoutReplyOrDeadline(t *testing.T) {
	t.Parallel()
	failed := errors.New("failed")
	for _, tc := range []struct {
		name            string
		flush, deadline error
		reads           int
	}{
		{"reply and deadline set", nil, nil, 1},
		{"reply not sent", failed, nil, 0},
		{"deadline not set", nil, failed, 0},
	} {
		body := &counted{}
		q := &request{unread: body}
		q.linger(http.NewResponseController(controlled{httptest.NewRecorder(), tc.flush, tc.deadline}))
		if body.reads != tc.reads {
			t.Errorf("%s: %d reads of the body, want %d", tc.name, body.reads, tc.reads)
		}
	}
}
