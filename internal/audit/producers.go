// The registration gate of the log's producers. Every request handler and every
// background task that can write a record registers before it starts and
// releases once its last record is handed over. A stop closes the gate, so from
// the moment the last producer has returned no record can follow.

package audit

import (
	"math"
	"sync/atomic"
)

// The gate's word holds its closed bit and, above it, the number of
// registrations, so one atomic operation decides on both.
const (
	gateClosed   uint64 = 1
	gateProducer uint64 = 2
)

type producers struct {
	word atomic.Uint64
	// idle is closed once the gate is closed and no producer remains. It is made
	// before the gate closes, so whoever sees the closed bit sees it too.
	idle chan struct{}
}

// Register registers a producer before it does any work, and reports false once
// a stop has closed the registration: the caller then does nothing at all.
// Every true needs one Release.
func (a *AuditLog) Register() bool { return a.producers.register() }

// Release ends one registration, after the producer's last record.
func (a *AuditLog) Release() { a.producers.release() }

func (p *producers) register() bool {
	for {
		word := p.word.Load()
		if word&gateClosed != 0 {
			return false
		}
		if p.word.CompareAndSwap(word, word+gateProducer) {
			return true
		}
	}
}

// submit registers the hand-over of one record. A closed gate still takes it
// while a producer remains, since a producer needs no second registration for
// work it already owns.
func (p *producers) submit() bool {
	for {
		word := p.word.Load()
		if word == gateClosed {
			return false
		}
		if p.word.CompareAndSwap(word, word+gateProducer) {
			return true
		}
	}
}

func (p *producers) release() {
	word := p.word.Add(^(gateProducer - 1))
	switch {
	case word == gateClosed:
		close(p.idle)
	case word > math.MaxInt64:
		panic("audit: Release without Register")
	}
}

// shut closes the registration, once, and returns the channel that closes when
// no producer remains.
func (p *producers) shut() <-chan struct{} {
	idle := make(chan struct{})
	p.idle = idle
	if p.word.Or(gateClosed) == 0 {
		close(idle)
	}
	return idle
}

func (p *producers) active() uint64 { return p.word.Load() / gateProducer }
