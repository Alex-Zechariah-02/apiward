// The samples behind the block and mutex profiles, which Go takes only when
// asked: a deployment takes them while gateway.admin_profiling is on.

package gateway

import (
	"runtime"
	"sync"
)

const (
	// blockRate samples on average one blocking event for each this many
	// nanoseconds spent blocked.
	blockRate = 10_000
	// mutexRate samples on average one of this many contended lock events.
	mutexRate = 100
)

// sampling counts the deployments of this process that take the samples, since
// their rates belong to the whole process.
type sampling struct {
	mu     sync.Mutex
	users  int
	before int // the mutex rate the host program had set
}

var samples sampling

// startSampling turns the samples on for the whole process, unless another
// deployment did, and returns the function that ends them with the last one.
// Go does not tell the block rate a host program set before, so only the
// mutex rate is put back.
func startSampling() (stop func()) {
	samples.mu.Lock()
	defer samples.mu.Unlock()
	if samples.users == 0 {
		samples.before = runtime.SetMutexProfileFraction(mutexRate)
		runtime.SetBlockProfileRate(blockRate)
	}
	samples.users++
	return sync.OnceFunc(samples.leave)
}

func (s *sampling) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users--
	if s.users == 0 {
		runtime.SetMutexProfileFraction(s.before)
		runtime.SetBlockProfileRate(0)
	}
}
