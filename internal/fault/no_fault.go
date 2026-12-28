//go:build !faultinject

// No-op fault points for builds without the faultinject tag.

package fault

import (
	"context"
	"os"
	"time"
)

func CancelPoint(context.Context, string) {}

func CrashPoint(string) {}

func WriteAudit(file *os.File, data []byte, offset int64, sync func(*os.File) error) error {
	return writeAudit(file, data, offset, sync)
}

func FillAudit(file *os.File, zeros []byte, offset int64) (int, error) {
	return file.WriteAt(zeros, offset)
}

func AuditRollbackFault() error { return nil }

func RateClockFault() (int64, bool) { return 0, false }

func TimerFault() bool { return false }

func RollbackFault() error { return nil }

func CandidateReadFault() error { return nil }

func CandidateMissing() bool { return false }

func SignalCapture(string, string) {}

func WallOffset() time.Duration { return 0 }
