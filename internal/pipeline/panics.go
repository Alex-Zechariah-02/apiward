// The log of module panics: each module's first panic at once, then at most
// one line a minute with the number seen, so a module that panics on every
// request cannot fill the log.

package pipeline

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"
)

const panicReport = time.Minute

// panics counts each module's panics since its last log line.
type panics struct {
	mu   sync.Mutex
	seen map[string]panicCount
}

type panicCount struct {
	since   time.Time
	pending uint64
}

// report logs a panic that the caller recovered while module checked the
// request, unless the module had a line within panicReport.
func (p *panics) report(module, request string, recovered any) {
	if count := p.due(module, time.Now()); count > 0 {
		slog.Error("panic in module", "module", module, "request_id", request, "count", count, "panic", fmt.Sprint(recovered), "stack", string(debug.Stack()))
	}
}

// due counts one panic of module at now and returns the number that a line
// written now covers; 0 while the last line is too recent.
func (p *panics) due(module string, now time.Time) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seen == nil {
		p.seen = make(map[string]panicCount)
	}
	entry := p.seen[module]
	entry.pending++
	if now.Sub(entry.since) < panicReport {
		p.seen[module] = entry
		return 0
	}
	p.seen[module] = panicCount{since: now}
	return entry.pending
}
