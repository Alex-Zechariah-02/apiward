// Comparing paths as the file system does.

package filecheck

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// SameFile reports whether a and b name one existing file or folder, also
// through a link or another spelling.
func SameFile(a, b string) bool {
	first, err1 := os.Stat(a)
	second, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(first, second)
}

// SamePath reports whether the absolute paths a and b name one file, which
// need not exist. Windows ignores the letter case of a name.
func SamePath(a, b string) bool {
	return sameName(filepath.Clean(a), filepath.Clean(b)) || SameFile(a, b)
}

func sameName(a, b string) bool {
	return a == b || runtime.GOOS == "windows" && strings.EqualFold(a, b)
}

// Within reports whether the absolute path names file or lies below it. file
// need not exist: its name in its folder counts.
func Within(path, file string) bool {
	folder, name := filepath.Split(filepath.Clean(file))
	for at := filepath.Clean(path); ; at = filepath.Dir(at) {
		parent := filepath.Dir(at)
		if parent == at {
			return false
		}
		if sameName(filepath.Base(at), name) && SamePath(parent, folder) {
			return true
		}
	}
}
