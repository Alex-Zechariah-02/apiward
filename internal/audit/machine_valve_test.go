// The disk of a log in the state machine tests: which of the files that the log
// opens work.

package audit

import (
	"os"
	"sync"
	"testing/synctest"
	"time"
)

// valve is what the log's disk does with the files that the log opens.
type valve struct {
	mu   sync.Mutex
	file *os.File
	err  error  // of each new file while set
	hook func() // called once, before the next new file is made
	// mute makes each new file one that takes no write.
	mute bool
	// busy is set when files are made over and over without a pause.
	busy bool
	made int // the files made at the time last
	last time.Time
}

func (v *valve) open(name string, flag int, perm os.FileMode) (*os.File, error) {
	if v.count() {
		synctest.Sleep(time.Second) // ends the loop
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	made := flag&os.O_EXCL != 0
	if hook := v.hook; made && hook != nil {
		v.hook = nil
		hook()
	}
	if made && v.err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: v.err}
	}
	file, err := os.OpenFile(name, flag, perm)
	if err == nil && made && v.mute {
		if err := file.Close(); err != nil {
			return nil, err
		}
		file, err = os.Open(name)
	}
	if err == nil {
		v.file = file
	}
	return file, err
}

// count notes one more file opened now, and reports whether they are endless.
func (v *valve) count() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if now := time.Now(); !now.Equal(v.last) {
		v.made, v.last = 0, now
	}
	v.made++
	v.busy = v.busy || v.made > endless
	return v.made > endless
}

// endless is more files than a log makes at one time: one at each second's retry,
// one for each rotation of a step and one for each file that it evicts.
const endless = 60

// looped reports whether the log made files without a pause.
func (v *valve) looped() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.busy
}

// set makes each new file fail with err, or work for nil.
func (v *valve) set(err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.err, v.mute = err, false
}

// silence makes each new file one that takes no write.
func (v *valve) silence() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.mute = true
}

// at calls hook before the next new file is made; nil calls nothing.
func (v *valve) at(hook func()) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hook = hook
}

// cut closes the log's open file, so its next write is refused.
func (v *valve) cut() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.file.Close()
}
