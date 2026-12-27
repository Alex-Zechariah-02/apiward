// Validation of security log active file names and fixed companion paths:
// refuses reserved suffixes, archive identity names and rotation names,
// comparing names with the host file system's case rules.

package audit

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

const (
	evictedSuffix  = ".evicted"
	reserveSuffix  = ".reserve"
	lockSuffix     = ".lock"
	archiveSuffix  = ".archive"
	tmpSuffix      = ".tmp"
	rotatedTimeFmt = "2006-01-02T15-04-05.000"
)

var (
	reservedSuffixes = []string{
		securitylog.PackedSuffix,
		evictedSuffix,
		".evict",
		reserveSuffix,
		lockSuffix,
		archiveSuffix,
		tmpSuffix,
	}
	reservedNames = []string{
		".apiward-archive",
		".fetch-archive",
	}
)

// CheckName refuses an active file name that matches a lock, reserve, archive
// identity, temporary, tombstone, compressed or rotation name.
func CheckName(active string) error {
	// Windows drops a trailing dot or space when it opens the file.
	path, err := filepath.Abs(active)
	if err != nil {
		return err
	}
	base := filepath.Base(path)
	folded := foldName(base)
	for _, name := range reservedNames {
		if folded == name {
			return fmt.Errorf("the file name must not be %q", name)
		}
	}
	for _, suffix := range reservedSuffixes {
		if strings.HasSuffix(folded, suffix) {
			return fmt.Errorf("the file name must not end with %q", suffix)
		}
	}
	if isRotationName(base) {
		return fmt.Errorf("the file name %q has the form of a rotated log file", base)
	}
	return nil
}

// Companions are the files with fixed names that the log at active writes
// beside itself, each under a temporary name first where applicable.
func Companions(active string) []string {
	paths := []string{active + lockSuffix}
	for _, path := range []string{reserveName(active), evictReserveName(active), ArchiveFile(active)} {
		paths = append(paths, path, path+tmpSuffix)
	}
	return paths
}

// Disjoint refuses two active log paths whose file or derived companion names
// can collide on the host file system.
func Disjoint(a, b string) error {
	left := append([]string{a}, Companions(a)...)
	right := append([]string{b}, Companions(b)...)
	for _, x := range left {
		rx := resolveBase(x)
		for _, y := range right {
			if filecheck.SamePath(rx, resolveBase(y)) {
				return fmt.Errorf("security logs %s and %s share derived file %s", a, b, filepath.Base(x))
			}
		}
	}
	return nil
}

func foldName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToLower(name)
	}
	return name
}

func isRotationName(base string) bool {
	if idx := strings.LastIndexByte(base, '.'); idx > 0 && idx < len(base)-1 {
		suffix := base[idx+1:]
		if n, err := strconv.Atoi(suffix); err == nil && n >= 1 && strconv.Itoa(n) == suffix {
			return true
		}
	}
	if hasRotationTimestamp(base) {
		return true
	}
	ext := filepath.Ext(base)
	return ext != "" && hasRotationTimestamp(strings.TrimSuffix(base, ext))
}

func hasRotationTimestamp(stem string) bool {
	if len(stem) < len(rotatedTimeFmt)+1 {
		return false
	}
	tail := stem[len(stem)-len(rotatedTimeFmt):]
	if stem[len(stem)-len(rotatedTimeFmt)-1] != '-' {
		return false
	}
	if runtime.GOOS == "windows" {
		tail = strings.ToUpper(tail)
	}
	_, err := time.Parse(rotatedTimeFmt, tail)
	return err == nil
}

func resolveBase(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	dir, err := filecheck.ResolveDir(filepath.Dir(abs))
	if err != nil {
		return abs
	}
	return filepath.Join(dir, filepath.Base(abs))
}
