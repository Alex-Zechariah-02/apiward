// The identity assertion's signing key: which file it is, whether the
// configuration may run without it, and how a missing key is reported.

package gateway

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Alex-Zechariah-02/apiward/internal/audit"
	"github.com/Alex-Zechariah-02/apiward/internal/pipeline"
)

// identityFile is the signing key's name beside the database when
// upstream.identity_key is absent; apiward install creates it.
const identityFile = "identity.pem"

// errIdentityMissing marks the missing signing key refusal independently of
// its operator-facing text.
var errIdentityMissing = errors.New("apiward install")

// identity resolves the signing key of u, by default the one beside database,
// the database in use. A present key file must load. A
// missing one is left for requireIdentity, so the operator commands, among
// them the install that creates it, still run.
func (cfg *nativeConfig) identity(u upstreamSettings, database string) error {
	if u.UnsignedIdentity {
		cfg.unsigned = true
		return nil
	}
	cfg.identityKey = filepath.Join(filepath.Dir(database), identityFile)
	if u.IdentityKey != nil {
		cfg.identityKey = *u.IdentityKey
	}
	if u.RetiringIdentityKey != nil {
		cfg.retiringIdentityKey = *u.RetiringIdentityKey
	}
	signer, err := loadIdentity(cfg.identityKey)
	if err != nil {
		return err
	}
	if signer == nil {
		return nil
	}
	if cfg.retiringIdentityKey != "" {
		signer, err = signer.WithRetiringKey(cfg.retiringIdentityKey)
		if err != nil {
			return fmt.Errorf("upstream.retiring_identity_key %s: %w", cfg.retiringIdentityKey, err)
		}
	}
	cfg.signer = signer
	cfg.controller.Signer = signer
	return nil
}

// requireIdentity refuses to serve with a missing signing key: identity
// headers are sent unsigned only when upstream.unsigned_identity says so.
func (cfg nativeConfig) requireIdentity() error {
	if cfg.unsigned || cfg.signer != nil {
		return nil
	}
	return fmt.Errorf("the identity key %s does not exist: %w creates it for a new deployment; an installed one needs its key file restored (upstreams trust its key ID), or set upstream.unsigned_identity to forward unsigned identity headers", cfg.identityKey, errIdentityMissing)
}

// checkpointSigner signs an operator command's audit checkpoints with the
// identity key, as the running gateway signs its own, so audit verify accepts
// the command's run. It loads a key install has just created; with no key, as
// before install or with unsigned identity, it signs nothing and audit verify
// reports that run.
func (cfg nativeConfig) checkpointSigner() (audit.Signer, error) {
	if cfg.signer != nil {
		return cfg.signer.Checkpoint, nil
	}
	if cfg.unsigned {
		return nil, nil
	}
	signer, err := loadIdentity(cfg.identityKey)
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, nil
	}
	return signer.Checkpoint, nil
}

// loadIdentity loads the signing key at path. An absent file returns nil,
// nil: a missing key is each caller's case, not a load error.
func loadIdentity(path string) (*pipeline.Signer, error) {
	signer, err := pipeline.LoadSigner(path)
	if errors.Is(err, fs.ErrNotExist) {
		// A link to a missing file is a broken setting, not an absent key.
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("upstream.identity_key %s: %w", path, err)
	}
	return signer, nil
}
