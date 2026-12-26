// The eviction pass of both logs: the archive-budget, log-budget and
// disk-pressure rules run in order over one listing. The caller's rules
// pick each file and its Evict call removes it. A file that Evict cannot
// describe or delete stays and still counts against its folder's budget, so it never
// stops the eviction of the other files.

package securitylog

import (
	"context"
	"errors"
	"slices"
)

// ErrUnreadable marks the error an eviction returns for a file it cannot
// describe or delete, wrapped with its cause: fmt.Errorf("%w: %w", ErrUnreadable, err).
// Trim keeps that file and goes on.
var ErrUnreadable = errors.New("cannot be read or deleted")

// Choice is a rule's pick: one candidate, or nothing for the zero value.
// Take makes it.
type Choice struct {
	picked bool
	at     int
	seen   uint64
}

// Take picks candidates[at], or nothing when at is negative (OldestOver's
// answer when no file must go). seen is the space-failure count that the
// caller records once the file is gone.
func Take(at int, seen uint64) Choice {
	if at < 0 {
		return Choice{}
	}
	return Choice{picked: true, at: at, seen: seen}
}

// Rule is one eviction rule. Pick chooses from candidates, the listed files
// that the pass has not kept. kept gives the bytes that the pass keeps in
// the archive (true) or the log folder (false), which count against that
// folder's bound.
type Rule struct {
	Reason string
	Pick   func(candidates []File, kept func(archived bool) int64) Choice
}

// Eviction is one file that a rule picked, a copy that Evict may keep.
// Older reports that the listing still holds an older file. Seen is the
// picking rule's count (Take).
type Eviction struct {
	File   File
	Older  bool
	Reason string
	Seen   uint64
}

// Pass is one eviction pass; every field is required. Evict removes e.File for e.Reason. Report hears
// each file that Evict failed on, before Trim keeps it (ErrUnreadable) or
// ends the pass (any other error).
type Pass struct {
	Rules  []Rule
	Evict  func(e Eviction) error
	Report func(f File, err error)
}

// Trim runs each rule of p until it picks nothing, every file left is kept
// or ctx ends. It returns the files left, and the error that ended the pass.
// files itself is not changed. files is sorted oldest first.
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
			// The rule gets a copy: what it does there never changes which file goes.
			choice := rule.Pick(slices.Clone(candidates), held)
			if !choice.picked {
				break
			}
			chosen := candidates[choice.at]
			at := slices.IndexFunc(files, func(f File) bool { return f.Path() == chosen.Path() })
			err := p.Evict(Eviction{File: chosen, Older: at > 0, Reason: rule.Reason, Seen: choice.seen})
			if err == nil {
				files = slices.Delete(files, at, at+1)
				continue
			}
			p.Report(chosen, err)
			if !errors.Is(err, ErrUnreadable) {
				return files, err
			}
			kept[chosen.Path()] = true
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
