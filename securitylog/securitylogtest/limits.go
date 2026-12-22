// The limits the two security logs keep equal: both security logs test
// their own constants against Shared, and the room rule of the log folder
// against Folders, so the two lists cannot drift apart.

package securitylogtest

import (
	"slices"
	"time"
)

// Limits is the set of constants both security logs share: the file size
// and count, the queue an in-flight count derives and what it reserves for
// acknowledged records, the audit wait, the archive bound, the free-space
// threshold and the reserve, and the archiver's period, retry and pause.
type Limits struct {
	// FileBytes is the size of one log file.
	FileBytes int64
	// Files is how many files the log folder holds.
	Files int
	// InFlight is the requests a deployment admits at once.
	InFlight int64
	// Queue is the events the log's queue holds.
	Queue int
	// Notes is how many queued events may lack an acknowledgement.
	Notes int
	// Wait is how long an acknowledged record may wait for its sync.
	Wait time.Duration
	// ArchiveBytes bounds the archive folder.
	ArchiveBytes int64
	// MinFree is the free share of a disk, in percent, below which files are evicted.
	MinFree int
	// Reserve is the size of the reserve file.
	Reserve int64
	// Period is how often the archiver looks without a rotation.
	Period time.Duration
	// Retry is how often a log without space retries a write.
	Retry time.Duration
	// Pause is how long the reserve is not made again after a release.
	Pause time.Duration
}

// Shared returns the limits both security logs test their constants
// against.
func Shared() Limits {
	return Limits{
		FileBytes:    64 << 20,
		Files:        8,
		InFlight:     1024,
		Queue:        4096,
		Notes:        3072,
		Wait:         2 * time.Second,
		ArchiveBytes: 10 << 30,
		MinFree:      10,
		Reserve:      64 << 20,
		Period:       10 * time.Second,
		Retry:        time.Second,
		Pause:        time.Minute,
	}
}

// Folder is one case of the log folder's room rule: Limit and Files bound
// the log, Sizes are the rotated files' sizes in bytes and Room is whether
// one more file still fits.
type Folder struct {
	Name  string
	Limit int64
	Files int
	Sizes []int64
	Room  bool
}

// Folders returns the room-rule cases both security logs run.
func Folders() []Folder {
	return []Folder{
		{Name: "no files", Limit: 512, Files: 8, Room: true},
		{Name: "six files of 512 bytes", Limit: 512, Files: 8, Sizes: slices.Repeat([]int64{512}, 6), Room: true},
		{Name: "six files of 1024 bytes", Limit: 512, Files: 8, Sizes: slices.Repeat([]int64{1024}, 6), Room: true},
		{Name: "five files of 512 bytes and seven of 10", Limit: 512, Files: 8, Sizes: append(slices.Repeat([]int64{512}, 5), slices.Repeat([]int64{10}, 7)...), Room: true},
		{Name: "seven files of 512 bytes", Limit: 512, Files: 8, Sizes: slices.Repeat([]int64{512}, 7), Room: false},
		{Name: "six files of 512 bytes and one of 1", Limit: 512, Files: 8, Sizes: append(slices.Repeat([]int64{512}, 6), 1), Room: false},
	}
}
