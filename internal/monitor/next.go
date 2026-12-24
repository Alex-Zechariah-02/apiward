// Where a stopped search goes on: at a file the log still has when the answer
// is made, as files can go while the search runs.

package monitor

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// renew checks result.Next against s, a snapshot taken after the scan. When
// that file is gone, Next names the newest older file left, or nothing, and
// the files that identify finds missing now are missing too. On an error,
// result is as it was.
func (h *held) renew(s audit.Snapshot, result *Result) error {
	stopped, first := h.files[h.at], result.Next.First
	there, err := stopped.remains(s, first)
	// While the archive folder cannot be listed, the file may be in it.
	if err != nil || there || s.Unlisted != nil {
		return err
	}
	files, missing, err := identify(s)
	if err != nil {
		return err
	}
	// The file that was active keeps its first record when a rotation renames it.
	if stopped.path == s.Path && slices.ContainsFunc(files, func(f logFile) bool { return f.err == nil && f.id == first }) {
		return nil
	}
	result.Next = nil
	for _, name := range missing {
		if !slices.Contains(result.Missing, name) {
			result.Missing = append(result.Missing, name)
		}
	}
	last, rotated := securitylog.Parse(stopped.plain(), s.Path)
	for _, f := range files {
		// Every rotated file is older than the active one.
		if slices.ContainsFunc(h.listed, func(r securitylog.File) bool {
			return r.Plain() == f.plain() && (!rotated || securitylog.LowFirst.Compare(r, last) < 0)
		}) {
			return f.stopAt(-1, result)
		}
	}
	return nil
}

func (f logFile) plain() string {
	return strings.TrimSuffix(filepath.Base(f.path), securitylog.PackedSuffix)
}

// remains reports whether s has f under its name. The file that was active is
// known by first, its first record's ID, as a new file takes its name.
func (f logFile) remains(s audit.Snapshot, first string) (bool, error) {
	if f.path != s.Path {
		return slices.ContainsFunc(s.Files, func(r securitylog.File) bool { return r.Plain() == f.plain() }), nil
	}
	if s.Active == nil {
		return false, nil
	}
	head, err := readHead(s.Active)
	return err == nil && head.ID == first, err
}

// renewed runs h.renew on the log's files of this moment.
func (h *held) renewed(log *audit.AuditLog, result *Result) error {
	return log.Snapshot(func(s audit.Snapshot) (err error) {
		if s.Active != nil {
			defer func() { err = errors.Join(err, s.Active.Close()) }()
		}
		return h.renew(s, result)
	})
}
