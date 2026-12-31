// The operator's upstream network settings: whether public addresses are
// allowed, and the TLS profiles (CA pin, client certificate) upstream URLs
// name by ID. Loaded from files at start and on key reload.

package forward

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Alex-Zechariah-02/apiward/internal/compile"
	"github.com/Alex-Zechariah-02/apiward/internal/filecheck"
	"github.com/Alex-Zechariah-02/apiward/internal/policy"
)

const (
	// MaxProfiles bounds the TLS profiles of one operator file: one per
	// upstream trust domain, far more than a small team runs.
	MaxProfiles = 32
	// maxPEMBytes bounds each certificate or key file: a long chain with an
	// RSA 8,192-bit key stays well below it.
	maxPEMBytes = 64 << 10
	// maxPinned bounds the certificates of one CA file: room for a root and
	// intermediates during a rotation, not a whole system store.
	maxPinned = 16
	// minRSABits is the smallest RSA client key accepted (NIST SP 800-131A:
	// 2,048 bits is the floor for RSA).
	minRSABits = 2048
)

// errRootCount refuses a CA file outside 1 to maxPinned certificates.
var errRootCount = fmt.Errorf("must hold 1 to %d certificates", maxPinned)

// ProfileSettings is one TLS profile of the operator file.
type ProfileSettings struct {
	ID                    string `json:"id"`
	CAFile                string `json:"ca_file"`
	ClientCertificateFile string `json:"client_certificate_file"`
	ClientKeyFile         string `json:"client_key_file"`
}

// ProfileInfo describes a loaded profile without its file paths or keys.
type ProfileInfo struct {
	ID                string     `json:"id"`
	CAPinned          bool       `json:"ca_pinned"`
	ClientCertificate bool       `json:"client_certificate"`
	ExpiresAt         *time.Time `json:"client_certificate_expires_at"`
}

// Network is a loaded, immutable set of upstream network settings. It
// satisfies compile.Network.
type Network struct {
	public   bool
	profiles map[string]*profile
	// sessions holds each profile's TLS session cache, "" for endpoints
	// without a profile; empty when resumption is off.
	sessions map[string]*sessionCache
}

type profile struct {
	roots       *x509.CertPool // nil: the system roots
	certificate *tls.Certificate
	info        ProfileInfo
}

// sameProfile reports whether other holds the profile name exactly as n
// does: both without it, or with an equal CA pin and client certificate. A
// connection made under n is then one other would make.
func (n *Network) sameProfile(other *Network, name string) bool {
	if n == nil || other == nil || n.public != other.public {
		return false
	}
	a, b := n.profiles[name], other.profiles[name]
	if a == nil || b == nil {
		return a == nil && b == nil && name == ""
	}
	if (a.roots == nil) != (b.roots == nil) || a.roots != nil && !a.roots.Equal(b.roots) {
		return false
	}
	if (a.certificate == nil) != (b.certificate == nil) {
		return false
	}
	return a.certificate == nil || slices.EqualFunc(a.certificate.Certificate, b.certificate.Certificate, bytes.Equal)
}

// LoadNetwork reads every profile's files. It fails on the first profile
// that is invalid, naming it; it never returns a partial set. TLS sessions
// to upstreams are resumed for at most sessionLifetime; 0 turns resumption
// off.
func LoadNetwork(public bool, settings []ProfileSettings, sessionLifetime time.Duration) (*Network, error) {
	if len(settings) > MaxProfiles {
		return nil, fmt.Errorf("upstream.tls_profiles holds more than %d profiles", MaxProfiles)
	}
	n := &Network{public: public, profiles: map[string]*profile{}, sessions: map[string]*sessionCache{}}
	for i, s := range settings {
		if err := policy.CheckID(s.ID, "id"); err != nil {
			return nil, fmt.Errorf("upstream.tls_profiles[%d].id is not a valid identifier", i)
		}
		if n.profiles[s.ID] != nil {
			return nil, fmt.Errorf("upstream.tls_profiles[%d].id %q is repeated", i, s.ID)
		}
		p, err := loadProfile(s)
		if err != nil {
			return nil, fmt.Errorf("upstream TLS profile %q: %w", s.ID, err)
		}
		n.profiles[s.ID] = p
	}
	if sessionLifetime > 0 {
		n.sessions[""] = newSessionCache(sessionLifetime)
		for id := range n.profiles {
			n.sessions[id] = newSessionCache(sessionLifetime)
		}
	}
	return n, nil
}

func loadProfile(s ProfileSettings) (*profile, error) {
	p := &profile{info: ProfileInfo{ID: s.ID}}
	if s.CAFile != "" {
		roots, err := loadRoots(s.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		p.roots, p.info.CAPinned = roots, true
	}
	if (s.ClientCertificateFile == "") != (s.ClientKeyFile == "") {
		return nil, errors.New("client_certificate_file and client_key_file must be set together")
	}
	if s.ClientCertificateFile == "" {
		return p, nil
	}
	certificate, err := LoadCertificate(s.ClientCertificateFile, s.ClientKeyFile)
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	expires := certificate.Leaf.NotAfter.UTC()
	p.certificate, p.info.ClientCertificate, p.info.ExpiresAt = certificate, true, &expires
	return p, nil
}

// ReadPEM reads a PEM file at an absolute path, at most maxPEMBytes, after
// check, when given, accepted the opened file's information
// (filecheck.Read).
func ReadPEM(path string, check func(os.FileInfo) error) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("the path must be absolute")
	}
	return filecheck.Read(path, maxPEMBytes, check)
}

// Blocks reports whether data holds count PEM blocks. The PEM reader goes past a damaged
// block to the next whole one without a word, so a caller compares what it has read.
func Blocks(data []byte, count int) bool {
	begin := []byte("-----BEGIN ")
	found := bytes.Count(data, append([]byte("\n"), begin...))
	if bytes.HasPrefix(data, begin) {
		found++
	}
	return found == count
}

// whole reports whether every PEM block of data can be read.
func whole(data []byte) bool {
	count := 0
	for block, rest := pem.Decode(data); block != nil; block, rest = pem.Decode(rest) {
		count++
	}
	return Blocks(data, count)
}

func loadRoots(path string) (*x509.CertPool, error) {
	data, err := ReadPEM(path, filecheck.Trusted)
	if err != nil {
		return nil, err
	}
	roots, count := x509.NewCertPool(), 0
	block, rest := pem.Decode(data)
	for ; block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("holds a %s block; only CERTIFICATE blocks are allowed", block.Type)
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		roots.AddCert(certificate)
		count++
	}
	if len(bytes.TrimSpace(rest)) != 0 || !Blocks(data, count) {
		return nil, errors.New("holds data that is no readable certificate")
	}
	if count == 0 || count > maxPinned {
		return nil, errRootCount
	}
	return roots, nil
}

// LoadCertificate reads a certificate chain (leaf first) and its private key
// from absolute paths: the key a PKCS #8 RSA key of at least 2,048 bits or
// an ECDSA P-256 key, in a file the group and others cannot read on Unix.
// The returned certificate's Leaf is parsed.
func LoadCertificate(certificateFile, keyFile string) (*tls.Certificate, error) {
	chain, err := ReadPEM(certificateFile, nil)
	if err != nil {
		return nil, fmt.Errorf("certificate file: %w", err)
	}
	key, err := ReadPEM(keyFile, filecheck.Secret)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if block, _ := pem.Decode(key); block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("the key file must hold a PKCS #8 PRIVATE KEY block")
	}
	if !whole(chain) || !whole(key) {
		return nil, errors.New("the certificate or key file holds a block that cannot be read")
	}
	certificate, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, errors.New("the certificate and key do not form a pair")
	}
	switch k := certificate.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < minRSABits {
			return nil, fmt.Errorf("an RSA key must have at least %d bits", minRSABits)
		}
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("an ECDSA key must use P-256")
		}
	default:
		return nil, errors.New("the key must be RSA or ECDSA P-256")
	}
	return &certificate, nil
}

// Public reports whether upstreams may use public addresses.
func (n *Network) Public() bool { return n.public }

// Has reports whether a TLS profile with that ID is loaded.
func (n *Network) Has(id string) bool { return n.profiles[id] != nil }

// Profiles describes the loaded profiles, by ID.
func (n *Network) Profiles() []ProfileInfo {
	items := make([]ProfileInfo, 0, len(n.profiles))
	for _, p := range n.profiles {
		info := p.info
		if info.ExpiresAt != nil {
			expires := *info.ExpiresAt
			info.ExpiresAt = &expires
		}
		items = append(items, info)
	}
	slices.SortFunc(items, func(a, b ProfileInfo) int { return strings.Compare(a.ID, b.ID) })
	return items
}

// clientConfig is the TLS configuration of a connection to e: TLS 1.2 or
// later, HTTP/1.1 only, the certificate verified for e's host against the
// profile's CA pin or the system roots, the profile's client certificate if
// it has one, and the profile's session cache when resumption is on.
func (n *Network) clientConfig(e *compile.Endpoint) (*tls.Config, error) {
	// TLS 1.2 or later, Go's client floor; ALPN offers only the HTTP/1.1 the pool models.
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: e.ServerName(), NextProtos: []string{"http/1.1"}}
	if cache := n.sessions[e.Profile()]; cache != nil {
		config.ClientSessionCache = cache
	}
	if e.Profile() == "" {
		return config, nil
	}
	p := n.profiles[e.Profile()]
	if p == nil {
		return nil, errProfileMissing
	}
	config.RootCAs = p.roots
	if p.certificate != nil {
		config.Certificates = []tls.Certificate{*p.certificate}
	}
	return config, nil
}
