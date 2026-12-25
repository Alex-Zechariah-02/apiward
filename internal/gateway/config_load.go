// Reading the configuration file: a regular file, checked before and after
// it is opened, decoded strictly with ${NAME} references resolved from the
// environment, then the files it names (upstream TLS profiles, identity key).

package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/forward"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

// settingsSource names the configuration file a gateway read and the SHA-256
// of its bytes, for the start record.
type settingsSource struct {
	path   string
	digest string
}

// loadNativeConfig reads and checks the configuration file at path and reads
// the files it names. The controller checks the rest of its own settings, the
// admin address and the trust key, before it opens the database.
func loadNativeConfig(path string) (nativeConfig, error) {
	cfg, err := readNativeConfig(path)
	if err != nil {
		return nativeConfig{}, err
	}
	return cfg.loadFiles()
}

// readNativeConfig reads and checks the configuration file at path alone,
// without the key and certificate files it names: what the health command
// needs.
func readNativeConfig(path string) (nativeConfig, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nativeConfig{}, err
	}
	data, err := readSettings(path)
	if err != nil {
		return nativeConfig{}, err
	}
	settings, err := decodeNativeFile(data)
	if err != nil {
		return nativeConfig{}, err
	}
	cfg, err := settings.check()
	if err != nil {
		return nativeConfig{}, err
	}
	sum := sha256.Sum256(data)
	cfg.source = settingsSource{path: path, digest: hex.EncodeToString(sum[:])}
	return cfg, nil
}

// PolicyLimits reads the configuration file at path and returns its
// resolved capacity limits, which the policy tools check a policy against.
func PolicyLimits(path string) (policy.Limits, error) {
	cfg, err := readNativeConfig(path)
	if err != nil {
		return policy.Limits{}, err
	}
	return cfg.controller.Limits, nil
}

// readSettings reads the file at path, which must name a regular file,
// directly or through links (a container's mounted configuration): it is
// checked before it is opened, since opening a device or pipe can block, and
// again once open, so a file swapped in between is refused. The settings
// name the database, the audit log and the trusted keys, so the file is
// trusted as a key is: no other local account may rewrite it.
func readSettings(path string) ([]byte, error) {
	data, err := filecheck.Read(path, maxConfigBytes, filecheck.Trusted)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

// loadFiles reads the files the settings name beyond the configuration file:
// the upstream TLS profiles and the identity signing key.
func (cfg nativeConfig) loadFiles() (nativeConfig, error) {
	if err := cfg.loadNetwork(); err != nil {
		return cfg, err
	}
	err := cfg.identity(cfg.file.Upstream, cfg.controller.Database)
	return cfg, err
}

// loadNetwork reads the upstream TLS profiles, the files a keys reload
// applies besides the verification keys.
func (cfg *nativeConfig) loadNetwork() error {
	u := cfg.file.Upstream
	network, err := forward.LoadNetwork(u.AllowPublicAddresses, u.TLSProfiles, cfg.sessionLife)
	if err != nil {
		return err
	}
	cfg.controller.Network = network
	return nil
}

// decodeNativeFile parses the configuration document. It refuses what
// encoding/json alone would accept ambiguously: repeated or non-lowercase
// member names, unknown members and anything after the document.
func decodeNativeFile(data []byte) (nativeFile, error) {
	// The document's kind and version are read first, so a file written for
	// another gateway or version is reported as such rather than as a set of
	// unknown members.
	decoder := json.NewDecoder(bytes.NewReader(data))
	var header map[string]json.RawMessage
	if err := decoder.Decode(&header); err != nil || header == nil {
		if _, wrongType := errors.AsType[*json.UnmarshalTypeError](err); wrongType || err == nil {
			return nativeFile{}, configCause{cause: errNotObject, err: errors.New("the file is not a JSON object")}
		}
		return nativeFile{}, configCause{cause: errNotJSON, err: errors.New("the file is not valid JSON")}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nativeFile{}, configCause{cause: errTrailingData, err: errors.New("the file holds data after the JSON value")}
	}
	if _, legacy := header["apps"]; legacy {
		return nativeFile{}, configCause{cause: errLegacyConfig, err: errors.New("this is a Caddy configuration (top-level \"apps\"); write a native configuration instead, it is not converted automatically")}
	}
	if err := policy.CheckMembers(data, maxConfigDepth); err != nil {
		policyErr, _ := errors.AsType[*policy.PolicyError](err)
		switch {
		case policyErr != nil && policyErr.Code == policy.CodeDuplicateMember:
			return nativeFile{}, configCause{cause: errDuplicateMember, err: fmt.Errorf("member %q is repeated in one object", policyErr.Field)}
		case policyErr != nil && policyErr.Code == policy.CodeUnknownField:
			return nativeFile{}, configCause{cause: errMemberCase, err: errors.New("a member name is not made of lower-case letters, digits and underscores")}
		case policyErr != nil && policyErr.Code == policy.CodeLimitExceeded:
			return nativeFile{}, configCause{cause: errNotJSON, err: errors.New("the document is nested too deeply")}
		}
		return nativeFile{}, configCause{cause: errNotJSON, err: errors.New("the file is not valid JSON")}
	}
	var version int
	if err := json.Unmarshal(header["version"], &version); err != nil || version != nativeConfigVersion {
		return nativeFile{}, refuseCause("version", errBadVersion, fmt.Errorf("version must be %d, the only configuration version this gateway reads", nativeConfigVersion))
	}
	data, err := resolveReferences(data)
	if err != nil {
		return nativeFile{}, err
	}

	// Its member names, nesting and end were checked above, on the file as
	// written: resolving references changes none of them.
	strict := json.NewDecoder(bytes.NewReader(data))
	strict.DisallowUnknownFields()
	var settings nativeFile
	if err := strict.Decode(&settings); err != nil {
		if typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
			return nativeFile{}, refuseCause(typeErr.Field, errWrongType, fmt.Errorf("%s: a JSON %s is not a valid value", typeErr.Field, typeErr.Value))
		}
		return nativeFile{}, configCause{cause: errUnknownField, err: errors.New(strings.TrimPrefix(err.Error(), "json: "))}
	}
	return settings, nil
}

// variableName is an environment variable name a reference may use.
var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// resolveReferences replaces every ${NAME} in the document's string values
// with the environment variable NAME, as Docker Compose does; "$${" writes a
// literal "${". An unset variable or a malformed reference is refused, so a
// setting never silently becomes empty.
func resolveReferences(data []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return nil, configCause{cause: errNotJSON, err: errors.New("the file is not valid JSON")}
	}
	resolved, err := resolveValue(document, "")
	if err != nil {
		return nil, err
	}
	return json.Marshal(resolved)
}

// resolveValue resolves the references in value, whose setting name is at.
func resolveValue(value any, at string) (any, error) {
	var err error
	switch v := value.(type) {
	case string:
		return resolveString(v, at)
	case map[string]any:
		resolved := make(map[string]any, len(v))
		for _, name := range slices.Sorted(maps.Keys(v)) { // one file always names the same fault
			if resolved[name], err = resolveValue(v[name], strings.TrimPrefix(at+"."+name, ".")); err != nil {
				return nil, err
			}
		}
		return resolved, nil
	case []any:
		for i, member := range v {
			if v[i], err = resolveValue(member, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return nil, err
			}
		}
	}
	return value, nil
}

// resolveString resolves the references in one string setting.
func resolveString(s, at string) (string, error) {
	var out strings.Builder
	for {
		start := strings.Index(s, "${")
		if start < 0 {
			out.WriteString(s)
			return out.String(), nil
		}
		if start > 0 && s[start-1] == '$' {
			out.WriteString(s[:start-1])
			out.WriteString("${")
			s = s[start+2:]
			continue
		}
		length := strings.IndexByte(s[start:], '}')
		if length < 0 || !variableName.MatchString(s[start+2:start+length]) {
			return "", refuseCause(at, errBadReference, fmt.Errorf("%s: a ${ must start a reference ${NAME} to an environment variable (write $${ for a literal ${)", at))
		}
		name := s[start+2 : start+length]
		value, set := os.LookupEnv(name)
		if !set {
			return "", refuseCause(at, errUnsetEnv, fmt.Errorf("%s: the environment variable %s is not set", at, name))
		}
		out.WriteString(s[:start])
		out.WriteString(value)
		s = s[start+length+1:]
	}
}
