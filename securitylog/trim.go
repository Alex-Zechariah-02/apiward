// The eviction pass of both logs: the archive-budget, log-budget and
// disk-pressure rules run in order over one listing. The caller's rules
// pick each file and its Evict call removes it. A file that Evict cannot
// describe stays and still counts against its folder's budget, so it never
// stops the eviction of the other files.

package securitylog

import (
	"context"
	"errors"
	"slices"
)

// ErrUnreadable marks the error an eviction returns for a file it cannot
// describe, wrapped with its cause: fmt.Errorf("%w: %w", ErrUnreadable, err).
// Trim keeps that file and goes on.
var ErrUnreadable = errors.New("cannot be described")

// Choice is a rule's pick. At indexes the candidates, -1 for none. Seen is
// the space-failure count that the caller records once the file is gone.
type Choice struct {
	At   int
	Seen uint64
}

// Rule is one eviction rule. Pick chooses from candidates, the listed files
// that the pass has not kept. kept gives the bytes that the pass keeps in
// the archive (true) or the log folder (false), which count against that
// folder's bound.
type Rule struct {
	Reason string
	Pick   func(candidates []File, kept func(archived bool) int64) Choice
}

// Pass is one eviction pass. Evict removes files[at] for reason; files is
// the listing left and seen is the picking rule's Choice.Seen. Report hears
// each file that Evict failed on, before Trim keeps it (ErrUnreadable) or
// ends the pass (any other error).
type Pass struct {
	Rules  []Rule
	Evict  func(files []File, at int, reason string, seen uint64) error
	Report func(f File, err error)
}

// Trim runs each rule of p until it picks nothing, every file left is kept
// or ctx ends. It returns the files left, and the error that ended the pass.
// files itself is not changed.
func Trim(ctx context.Context, files []File, p Pass) ([]File, error) {
	files = slices.Clone(files)
	kept := map[string]bool{}
	held := func(archived bool) int64 {
		var sum int64
		for _, f := range files {
			if kept[f.Path()] && f.Archived == archived {
				sum += f.Bytes
			}
		}
		return sum
	}
	for _, rule := range p.Rules {
		for len(files) > 0 && ctx.Err() == nil {
			candidates := slices.DeleteFunc(slices.Clone(files), func(f File) bool { return kept[f.Path()] })
			if len(candidates) == 0 {
				break
			}
			picked := rule.Pick(candidates, held)
			if picked.At < 0 {
				break
			}
			at := slices.IndexFunc(files, func(f File) bool { return f.Path() == candidates[picked.At].Path() })
			err := p.Evict(files, at, rule.Reason, picked.Seen)
			if err == nil {
				files = slices.Delete(files, at, at+1)
				continue
			}
			p.Report(files[at], err)
			if !errors.Is(err, ErrUnreadable) {
				return files, err
			}
			kept[files[at].Path()] = true
		}
	}
	return files, nil
}

// OldestOver picks the oldest file of one folder (the archive when archived,
// else the log folder) while that folder's files hold more than bound
// bytes, or -1. files must be sorted oldest first.
func OldestOver(files []File, archived bool, bound int64) int {
	var held int64
	first := -1
	for i, f := range files {
		if f.Archived != archived {
			continue
		}
		held += f.Bytes
		if first < 0 {
			first = i
		}
	}
	if first < 0 || held <= bound {
		return -1
	}
	return first
}
