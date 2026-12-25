// Profiles of the running gateway: Go's standard runtime profiles, served
// while gateway.admin_profiling is on. A CPU profile and a trace record for
// the seconds asked for; the others are written at once.

package admin

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"runtime/pprof"
	"runtime/trace"
	"sync"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/controller"
)

const (
	// The bounds of a CPU profile or trace, in seconds.
	defaultRecording = 30
	maxRecording     = 60
	// sessionCheck is how often a recording checks its session's idle expiry.
	sessionCheck = time.Second
	// stopTransfer bounds what is left to send once the gateway stops, within
	// the wait of that stop.
	stopTransfer = controller.ShutdownWait / 2
)

// download writes a profile to its client, each write within
// streamWriteWait. Once ctx is done it writes nothing more; a failed write
// ends ctx, so a recording whose client stalled ends too.
type download struct {
	w      http.ResponseWriter
	file   string
	ctx    context.Context
	cancel context.CancelCauseFunc
	mu     sync.Mutex // orders the deadline of a write and the one of cut
}

// cut ends the download, also a write in progress.
func (d *download) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancel(http.NewResponseController(d.w).SetWriteDeadline(time.Now()))
}

// extend gives the next write its time, unless the download has ended.
func (d *download) extend() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return http.NewResponseController(d.w).SetWriteDeadline(time.Now().Add(streamWriteWait))
}

// Write sends the profile's headers before its first byte, so an error found
// earlier can still be answered as JSON.
func (d *download) Write(data []byte) (int, error) {
	if err := d.extend(); err != nil {
		d.cut()
		return 0, err
	}
	header := d.w.Header()
	header.Set("Content-Type", "application/octet-stream")
	header.Set("Content-Disposition", `attachment; filename="`+d.file+`"`)
	header.Set("Cache-Control", "no-store")
	n, err := d.w.Write(data)
	if err != nil {
		d.cut()
	}
	return n, err
}

// flush sends what the server still buffers.
func (d *download) flush() {
	err := d.extend()
	if err == nil {
		err = http.NewResponseController(d.w).Flush()
	}
	if err != nil {
		d.cut()
	}
}

// finish closes the connection of a profile that was not sent in full, so
// its client never reads it as complete.
func (d *download) finish() {
	if d.ctx.Err() != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request, who caller) {
	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	name := r.PathValue("name")
	d := &download{w: w, file: name + ".pprof", ctx: ctx, cancel: cancel}
	switch name {
	case "cpu":
		s.record(d, r, who, pprof.StartCPUProfile, pprof.StopCPUProfile)
	case "trace":
		d.file = "trace.out"
		s.record(d, r, who, trace.Start, trace.Stop)
	case "heap", "allocs", "goroutine", "block", "mutex":
		if r.URL.RawQuery != "" {
			adminError(w, http.StatusBadRequest, "bad_request", "")
			return
		}
		s.send(d, who, func() {
			if err := pprof.Lookup(name).WriteTo(d, 0); err != nil {
				d.cut()
			}
		})
	default:
		adminError(w, http.StatusNotFound, "not_found", "")
	}
}

// record answers with what start records until the seconds asked for have
// passed. A stop of the gateway ends the recording early, and the client gets
// the part recorded until then; a client that left or a session that ended
// gets nothing more.
func (s *Server) record(d *download, r *http.Request, who caller, start func(io.Writer) error, stop func()) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !knownQuery(query, "seconds") {
		adminError(d.w, http.StatusBadRequest, "bad_request", "")
		return
	}
	seconds, valid := boundedNumber(query, "seconds", defaultRecording, maxRecording)
	if !valid {
		adminError(d.w, http.StatusBadRequest, "bad_request", "seconds")
		return
	}
	select {
	case s.recordings <- struct{}{}:
		defer func() { <-s.recordings }()
	default:
		adminError(d.w, http.StatusConflict, "busy", "")
		return
	}
	// Only a recording that another part of the process runs makes start fail.
	if err := start(d); err != nil {
		adminError(d.w, http.StatusConflict, "busy", "")
		return
	}
	s.watch(d, who, time.Duration(seconds)*time.Second, 0, nil)
	s.send(d, who, stop)
}

// send runs write, which sends the rest of d, and cuts d when that takes
// longer than any other answer may, or than a stop of the gateway waits.
func (s *Server) send(d *download, who caller, write func()) {
	sent := make(chan struct{})
	var watcher sync.WaitGroup
	watcher.Go(func() {
		if s.watch(d, who, controller.AdminWriteTimeout, stopTransfer, sent) {
			d.cut()
		}
	})
	func() {
		defer watcher.Wait()
		defer close(sent)
		write()
		d.flush()
	}()
	d.finish()
}

// watch reports whether length passed before sent closed or d ended. Once the
// gateway stops, at most grace of it is left. A session that ends cuts d.
func (s *Server) watch(d *download, who caller, length, grace time.Duration, sent <-chan struct{}) (expired bool) {
	limit := time.Now().Add(length)
	end := time.NewTimer(length)
	defer end.Stop()
	check := time.NewTicker(sessionCheck)
	defer check.Stop()
	stopping := s.control.Stopping()
	for !expired {
		select {
		case <-sent:
			return false
		case <-d.ctx.Done():
			return false
		case <-end.C:
			expired = true
		case <-stopping:
			stopping = nil
			end.Reset(min(time.Until(limit), grace))
		case <-who.session.Closed():
		case <-check.C:
		}
		if !s.sessions.Active(who.token, time.Now()) {
			d.cut()
			return false
		}
	}
	return true
}
