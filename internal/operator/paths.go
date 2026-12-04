// Path checks for operator commands.

package operator

import (
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/store"
)

func pathsAlias(a, b string) (bool, error) {
	var err error
	if a, err = filepath.Abs(a); err != nil {
		return false, err
	}
	if b, err = filepath.Abs(b); err != nil {
		return false, err
	}
	if runtime.GOOS == "windows" && strings.EqualFold(a, b) || a == b {
		return true, nil
	}
	return sameFile(a, b), nil
}

// CheckPaths refuses a deployment whose files (the configuration at
// configPath, the database and its companions, the audit log and the trust
// keys) are not distinct regular paths, and operator files of command that
// would overwrite any of them.
func CheckPaths(configPath string, cfg Config, command string, flags map[string]string) error {
	// Read-only inputs may be links (container secret mounts); writable
	// state may not.
	protected := []struct {
		name, path string
		readOnly   bool
	}{
		{"configuration", configPath, true},
		{"database", cfg.Database, false},
		{"audit log", cfg.AuditLog, false},
		{"deployment lock", cfg.Database + ".lock", false},
		{"database WAL", cfg.Database + "-wal", false},
		{"database SHM", cfg.Database + "-shm", false},
		{"database journal", cfg.Database + "-journal", false},
	}
	for _, file := range cfg.KeyFiles {
		protected = append(protected, struct {
			name, path string
			readOnly   bool
		}{"JWT public key", file, true})
	}
	if cfg.IdentityKey != "" {
		protected = append(protected, struct {
			name, path string
			readOnly   bool
		}{"identity key", cfg.IdentityKey, true})
	}
	for i, file := range protected {
		check := store.RegularPath
		if file.readOnly {
			check = store.ReadOnlyPath
		}
		if err := check(file.path); err != nil {
			return fmt.Errorf("%s: %w", file.name, err)
		}
		for _, previous := range protected[:i] {
			if alias, err := pathsAlias(file.path, previous.path); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("the %s (%s) and the %s (%s) name the same file; configuration paths must name distinct files", previous.name, previous.path, file.name, file.path)
			}
		}
	}
	var paths []string
	switch command {
	case "backup":
		paths = []string{flags["output"], flags["output"] + partialSuffix, manifestPath(flags["output"])}
	case "restore":
		if alias, err := pathsAlias(flags["backup"], cfg.Database); err != nil {
			return err
		} else if alias {
			return errors.New("the backup cannot be the live database")
		}
		paths = []string{flags["backup"], manifestPath(flags["backup"]), cfg.Database + restoreSuffix, cfg.Database + restoreSuffix + "-wal", cfg.Database + restoreSuffix + "-shm", cfg.Database + restoreSuffix + "-journal"}
	}
	for i, path := range paths {
		if err := store.RegularPath(path); err != nil {
			return err
		}
		for _, other := range protected {
			if alias, err := pathsAlias(path, other.path); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%s names the same file as the %s (%s); operator files must not touch deployment authority", path, other.name, other.path)
			}
		}
		for _, other := range paths[:i] {
			if alias, err := pathsAlias(path, other); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("%s and %s name the same file; the command's files must be distinct", other, path)
			}
		}
	}
	return nil
}
