// Path checks for operator commands.

package operator

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/securitylog"
)

func pathsAlias(a, b string) (bool, error) {
	var err error
	if a, err = resolveParent(a); err != nil {
		return false, err
	}
	if b, err = resolveParent(b); err != nil {
		return false, err
	}
	return filecheck.SamePath(a, b), nil
}

func resolveParent(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return resolveParentDir(abs), nil
}

func resolveParentDir(abs string) string {
	dir, err := filecheck.ResolveDir(filepath.Dir(abs))
	if err != nil {
		return abs
	}
	return filepath.Join(dir, filepath.Base(abs))
}

// CheckPaths refuses a deployment whose files (the configuration at
// configPath, the database and its companions, the audit log and the trust
// keys) are not distinct regular paths, and operator files of command that
// would overwrite any of them. The run command goes on without a log that the disk
// does not give now.
func CheckPaths(configPath string, cfg Config, command string, flags map[string]string) error {
	if err := audit.CheckName(cfg.AuditLog); err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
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
	}
	for _, file := range companionFiles() {
		protected = append(protected, struct {
			name, path string
			readOnly   bool
		}{"database " + file.name, cfg.Database + file.suffix, false})
	}
	for _, path := range audit.Companions(cfg.AuditLog) {
		protected = append(protected, struct {
			name, path string
			readOnly   bool
		}{"security log's own file", path, false})
	}
	if cfg.AuditStorage.Archive != "" {
		protected = append(protected, struct {
			name, path string
			readOnly   bool
		}{"archive identity file", filepath.Join(cfg.AuditStorage.Archive, ".apiward-archive"), false})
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
		check := filecheck.RegularPath
		if file.readOnly {
			check = filecheck.ReadOnlyPath
		}
		logs := file.name == "audit log" || file.name == "security log's own file"
		// An error of the archive's disk means that the archive is away, and the
		// log then keeps its files in the live folder: only a wrong file refuses.
		later := file.name == "archive identity file" || logs && command == "run"
		var disk *fs.PathError
		if err := check(file.path); err != nil && (!later || !errors.As(err, &disk)) {
			return fmt.Errorf("%s: %w", file.name, err)
		}
		for _, previous := range protected[:i] {
			if alias, err := pathsAlias(file.path, previous.path); err != nil {
				return err
			} else if alias {
				return fmt.Errorf("the %s (%s) and the %s (%s) name the same file; configuration paths must name distinct files", previous.name, previous.path, file.name, file.path)
			}
		}
		if !logs {
			if err := checkAuditDerived(cfg, file.name, file.path); err != nil {
				return err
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
		paths = []string{flags["backup"], manifestPath(flags["backup"]), cfg.Database + restoreSuffix}
		paths = append(paths, companions(cfg.Database+restoreSuffix)...)
	}
	for i, path := range paths {
		if err := filecheck.RegularPath(path); err != nil {
			return err
		}
		if err := checkAuditDerived(cfg, "operator file", path); err != nil {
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

// checkAuditDerived refuses path when it has the form of a rotated file of the
// security log in one of the two folders that hold them.
func checkAuditDerived(cfg Config, name, path string) error {
	log, err := resolveParent(cfg.AuditLog)
	if err != nil {
		return err
	}
	p, err := resolveParent(path)
	if err != nil {
		return err
	}
	folders := []string{filepath.Dir(log)}
	if cfg.AuditStorage.Archive != "" {
		archived, err := resolveParent(filepath.Join(cfg.AuditStorage.Archive, filepath.Base(log)))
		if err != nil {
			return err
		}
		folders = append(folders, filepath.Dir(archived))
	}
	if !slices.ContainsFunc(folders, func(dir string) bool { return filecheck.SamePath(dir, filepath.Dir(p)) }) {
		return nil
	}
	if _, ok := securitylog.Parse(filepath.Base(p), log); ok {
		return fmt.Errorf("the %s (%s) collides with a rotated security log name of %s", name, path, cfg.AuditLog)
	}
	return nil
}
