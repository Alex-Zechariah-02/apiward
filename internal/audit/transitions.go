// Read-only lookup of durable transition events across the retained log.

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

// TransitionMatch selects an event for a transition. A nonempty Reason
// distinguishes a stored refusal from other refusals using the same ID.
type TransitionMatch struct {
	Kind   string
	Reason string
}

type transitionScan struct {
	wanted map[string]TransitionMatch
	found  map[string]bool
	ends   map[string]int64
}

// FindTransitions reports which requested IDs have a matching event in the
// synced active log or a retained rotation, including compressed archives.
func (a *AuditLog) FindTransitions(ctx context.Context, wanted map[string]TransitionMatch) (map[string]bool, error) {
	if len(wanted) == 0 {
		return nil, nil
	}
	scan := transitionScan{wanted: wanted, found: make(map[string]bool, len(wanted)), ends: map[string]int64{}}
	if err := a.scanActive(ctx, &scan); err != nil {
		return nil, fmt.Errorf("reading active audit log: %w", err)
	}
	if len(scan.found) == len(wanted) {
		return scan.found, nil
	}
	archive := ""
	if a.archive != nil {
		archive = a.archive.dir
	}
	files, err := RotatedFiles(a.path, archive)
	if err != nil {
		return nil, err
	}
	for _, file := range slices.Backward(files) {
		if err := scan.rotated(ctx, file); err != nil {
			return nil, fmt.Errorf("reading audit rotation %s: %w", file.Name, err)
		}
		if len(scan.found) == len(wanted) {
			break
		}
	}
	return scan.found, nil
}

func (a *AuditLog) scanActive(ctx context.Context, scan *transitionScan) (err error) {
	if a.currentHealth() == healthDown {
		return errDown
	}
	file, info, err := filecheck.OpenRegular(a.path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	end := min(info.Size(), a.snapshot().active)
	current, err := filecheck.Regular(a.path)
	if err != nil {
		return err
	}
	// The writer publishes the synced length separately from the file name.
	if !os.SameFile(current, info) || a.currentHealth() == healthDown {
		return errors.New("active audit log changed while it was opened")
	}
	return scan.read(ctx, io.NewSectionReader(file, 0, end), filepath.Base(a.path))
}

func (s *transitionScan) rotated(ctx context.Context, rotation securitylog.File) (err error) {
	name := rotation.Plain()
	if rotation.Packed {
		damage, err := readPacked(rotation.Path(), func(input io.Reader) error {
			return s.read(ctx, input, name)
		})
		return errors.Join(damage, err)
	}
	file, info, err := filecheck.OpenRegular(rotation.Path())
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	return s.read(ctx, io.NewSectionReader(file, 0, info.Size()), name)
}

type transitionLine struct {
	ID         string `json:"event_id"`
	Transition string `json:"transition"`
	Kind       string `json:"kind"`
	Reason     string `json:"reason"`
	File       string `json:"file"`
	Offset     int64  `json:"offset"`
}

func (s *transitionScan) read(ctx context.Context, input io.Reader, name string) error {
	reader := bufio.NewReaderSize(input, MaxRecordBytes)
	end, replaced := s.ends[name]
	var offset, start, pendingAt int64
	var pending string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := reader.ReadSlice('\n')
		offset += int64(len(line))
		switch {
		case errors.Is(err, io.EOF):
			if pending != "" {
				s.found[pending] = true
			}
			return nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case err != nil:
			return err
		}
		var record transitionLine
		complete := offset-start == int64(len(line)) && (!replaced || offset <= end)
		if complete && (bytes.Contains(line, []byte(`"transition"`)) || bytes.Contains(line, []byte(`"audit.recovered"`))) {
			if json.Unmarshal(line, &record) != nil {
				record = transitionLine{}
			}
		}
		pending = s.accept(record, pending, pendingAt)
		pendingAt = start
		start = offset
	}
}

func (s *transitionScan) accept(record transitionLine, pending string, offset int64) string {
	torn := record.Kind == KindRecovered && record.File != "" && record.Reason == "" && record.Offset == offset
	if pending != "" && !torn {
		s.found[pending] = true
	}
	// Replacement leaves an unsynced tail in the rotated file it names.
	if record.Kind == KindRecovered && record.File != "" && record.Reason != "" {
		s.ends[record.File] = record.Offset
	}
	match, wanted := s.wanted[record.Transition]
	if wanted && record.ID != "" && record.Kind == match.Kind && (match.Reason == "" || record.Reason == match.Reason) {
		return record.Transition
	}
	return ""
}
