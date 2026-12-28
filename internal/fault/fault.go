//go:build faultinject

// Fault points for builds with the faultinject tag.

package fault

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Fault injection and test controls exist only in binaries built with the
// faultinject tag. The point to trigger is chosen by the GATEWAY_FAULT
// environment variable.

// faultEnabled reports whether GATEWAY_FAULT names this point. When
// GATEWAY_FAULT_ARMED names a file, the point applies only once that file
// exists, so a test can sign in before the security log starts failing.
func faultEnabled(name string) bool {
	if os.Getenv("GATEWAY_FAULT") != name {
		return false
	}
	armed := os.Getenv("GATEWAY_FAULT_ARMED")
	if armed == "" {
		return true
	}
	_, err := os.Stat(armed)
	return err == nil
}

// CandidateMissing reports whether a candidate read is to find nothing, as
// when the candidate was deleted after its commit.
func CandidateMissing() bool {
	return faultEnabled("candidate-read-missing")
}

func CandidateReadFault() error {
	if faultEnabled("candidate-read-unavailable") {
		return errors.New("injected candidate read failure")
	}
	return nil
}

// CancelPoint waits at the named point until the caller's context is done or
// two seconds pass, so a test can disconnect a client exactly there.
func CancelPoint(ctx context.Context, name string) {
	if !faultEnabled(name) {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
}

// CrashPoint terminates the process abruptly, without cleanup, to simulate a
// crash at a precise point in a transition.
func CrashPoint(name string) {
	if faultEnabled(name) {
		os.Exit(ExitCode)
	}
}

// WriteAudit writes data at offset and makes it durable with sync, unless a
// fault is injected: no space for any write (or only while the reserve file
// exists), a failed sync after any write,
// and, for a batch holding an admission, a write of half the data, a crash
// after half the data (a torn write), a crash between write and sync, or a
// sync held while the file GATEWAY_SYNC_HOLD names exists; or a failed write
// of a batch holding a request outcome or the outcome of a publishing
// transition. The writer may also be held before it writes, while the file
// GATEWAY_AUDIT_HOLD names exists; see hold.
func WriteAudit(file *os.File, data []byte, offset int64, sync func(*os.File) error) error {
	hold("GATEWAY_AUDIT_HOLD")
	admission := bytes.Contains(data, []byte(`"kind":"request.admitted"`))
	outcome := bytes.Contains(data, []byte(`"kind":"request.forwarded"`))
	published := false
	for _, kind := range []string{"transition.published", "cpa.activated", "cpa.confirmed", "cpa.rolled_back", "cpa.timed_out",
		"tpo.created", "tpo.revoked", "tpo.expired", "account.block", "account.unblock", "address.block", "address.unblock", "keys.reload"} {
		published = published || bytes.Contains(data, []byte(`"kind":"`+kind+`"`))
	}
	switch {
	case faultEnabled("audit-full"), faultEnabled("audit-full-rollback"):
		return noSpace(file)
	case faultEnabled("audit-full-reserve") && reserveExists(file, ".reserve"):
		// A disk that is full until the reserve file is deleted.
		return noSpace(file)
	case faultEnabled("audit-full-evict-reserve") && reserveExists(file, ".evict.reserve"):
		// A disk that is full until the eviction reserve file is deleted.
		return noSpace(file)
	case faultEnabled("audit-fail-outcome") && outcome:
		return errors.New("injected audit failure writing an outcome")
	case faultEnabled("audit-fail-published") && published:
		return errors.New("injected audit failure writing a transition outcome")
	case faultEnabled("audit-partial") && admission:
		file.WriteAt(data[:len(data)/2], offset)
		return errors.New("injected audit failure after a partial write")
	case faultEnabled("audit-torn-crash") && admission:
		file.WriteAt(data[:len(data)/2], offset)
		os.Exit(ExitCode)
	}
	return writeAudit(file, data, offset, func(file *os.File) error {
		switch {
		case faultEnabled("audit-sync"):
			return errors.New("injected audit sync failure")
		case faultEnabled("audit-crash-before-sync") && admission:
			os.Exit(ExitCode)
		case faultEnabled("audit-slow-sync") && admission:
			hold("GATEWAY_SYNC_HOLD")
		}
		return sync(file)
	})
}

// FillAudit writes zeros ahead of the records, or half of them when the fault
// leaves no space for a fill.
func FillAudit(file *os.File, zeros []byte, offset int64) (int, error) {
	if !faultEnabled("audit-full-fill") {
		return file.WriteAt(zeros, offset)
	}
	n, err := file.WriteAt(zeros[:len(zeros)/2], offset)
	return n, errors.Join(err, noSpace(file))
}

// AuditRollbackFault fails the sync that follows the rollback of a write
// without space.
func AuditRollbackFault() error {
	if faultEnabled("audit-full-rollback") {
		return diskFull()
	}
	return nil
}

// noSpace is the error a full disk gives a write to file.
func noSpace(file *os.File) error {
	return &os.PathError{Op: "write", Path: file.Name(), Err: diskFull()}
}

// diskFull is ENOSPC, or ERROR_DISK_FULL on Windows.
func diskFull() error {
	if runtime.GOOS == "windows" {
		return syscall.Errno(112)
	}
	return syscall.ENOSPC
}

func reserveExists(file *os.File, suffix string) bool {
	_, err := os.Stat(file.Name() + suffix)
	return err == nil
}

// holdLimit outlasts the queueing a test does behind a held writer on a
// loaded machine: a hold that ended early freed queue places and changed
// what the test counted.
const holdLimit = 2 * time.Minute

// hold holds the audit writer while the file the environment variable
// names exists, so a test can stop the writer at a known point and decide
// when it continues. Once held, the writer creates the file's ".held"
// companion and waits, for at most holdLimit, for the hold file to go away.
func hold(variable string) {
	path := os.Getenv(variable)
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err != nil {
		return
	}
	if err := os.WriteFile(path+".held", nil, 0o600); err != nil {
		os.Exit(ExitCode)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(holdLimit)
	defer timer.Stop()
	for {
		if _, err := os.Stat(path); err != nil {
			return
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			return
		}
	}
}

// RateClockFault lets tests set the limiter's clock: when GATEWAY_RATE_CLOCK
// names a file holding Unix milliseconds, the limiter reads its time there.
func RateClockFault() (int64, bool) {
	path := os.Getenv("GATEWAY_RATE_CLOCK")
	if path == "" {
		return 0, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	return ms, err == nil
}

// WallOffset lets tests move the controller's wall clock without changing the
// host clock: when GATEWAY_WALL_OFFSET names a file holding a number of
// milliseconds, the wall clock reads that much later (or earlier, if
// negative). The monotonic clock is not affected.
func WallOffset() time.Duration {
	path := os.Getenv("GATEWAY_WALL_OFFSET")
	if path == "" {
		return 0
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	const maxOffset = math.MaxInt64 / int64(time.Millisecond)
	const minOffset = math.MinInt64 / int64(time.Millisecond)
	if ms > maxOffset || ms < minOffset {
		os.Exit(ExitCode)
	}
	return time.Duration(ms) * time.Millisecond
}

// TimerFault suppresses the deadline timer so tests can observe the request
// path after a deadline passes but before the controller acts on it.
func TimerFault() bool { return faultEnabled("no-deadline-timer") }

// RollbackFault makes the base that a rollback restores fail to compile, as a
// damaged rollback target would.
func RollbackFault() error {
	if faultEnabled("rollback-target-invalid") {
		return errors.New("injected failure compiling the rollback target")
	}
	return nil
}

// SignalCapture appends the captured generation to a file when a request for
// the configured path has captured its generation, so a test can act at that
// exact point instead of sleeping. When GATEWAY_HOLD_RELEASE names a file, the
// request then waits, for at most ten seconds, until that file exists, so a
// test can publish a new generation before any later stage runs.
func SignalCapture(path, generation string) {
	if path == "" || path != os.Getenv("GATEWAY_HOLD_PATH") {
		return
	}
	// Owner-only mode, so other users of the host cannot read the capture points.
	file, err := os.OpenFile(os.Getenv("GATEWAY_HOLD_FILE"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(ExitCode)
	}
	if _, err := file.WriteString(generation + "\n"); err != nil {
		os.Exit(ExitCode)
	}
	if err := file.Close(); err != nil {
		os.Exit(ExitCode)
	}

	release := os.Getenv("GATEWAY_HOLD_RELEASE")
	if release == "" {
		return
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		if _, err := os.Stat(release); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			os.Exit(ExitCode)
		}
		select {
		case <-ticker.C:
		case <-timer.C:
			return
		}
	}
}
