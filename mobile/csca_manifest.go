package mobile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/gmrtd/gmrtd/cms"
)

// SignedCscaManifest is the publisher-authenticated metadata for one CSCA bundle.
// The exact manifestJSON bytes, not a re-marshaled struct, are verified.
type SignedCscaManifest struct {
	SchemaVersion int    `json:"schemaVersion"`
	Sequence      uint64 `json:"sequence"`
	IssuedAt      int64  `json:"issuedAt"`
	ExpiresAt     int64  `json:"expiresAt"`
	BundleSHA256  string `json:"bundleSha256"`
}

// VerifyAndBuildCscaPool authenticates a detached Ed25519 signature over the exact
// manifest bytes, checks bundle integrity and validity, enforces a caller-persisted
// minimum sequence, and only then parses the DER certificate bundle.
//
// trustedPublisherKey must be provisioned out-of-band and pinned by the application.
// minimumSequence must come from rollback-resistant persistent state. This function
// does not itself persist sequence state or establish ICAO CSCA authorization.
func VerifyAndBuildCscaPool(manifestJSON, signature, bundleDER []byte, trustedPublisherKey ed25519.PublicKey, minimumSequence uint64, now time.Time) (cms.CertPool, SignedCscaManifest, error) {
	var manifest SignedCscaManifest
	if len(trustedPublisherKey) != ed25519.PublicKeySize {
		return nil, manifest, errors.New("invalid pinned publisher public key")
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(trustedPublisherKey, manifestJSON, signature) {
		return nil, manifest, errors.New("CSCA manifest signature verification failed")
	}
	decoder := json.NewDecoder(bytes.NewReader(manifestJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return nil, manifest, fmt.Errorf("decode CSCA manifest: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return nil, manifest, errors.New("CSCA manifest contains trailing JSON data")
	} else if !errors.Is(err, io.EOF) {
		return nil, manifest, fmt.Errorf("decode trailing CSCA manifest data: %w", err)
	}
	canonicalJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, manifest, fmt.Errorf("canonicalize CSCA manifest: %w", err)
	}
	if !bytes.Equal(manifestJSON, canonicalJSON) {
		return nil, manifest, errors.New("CSCA manifest is not in canonical JSON form")
	}
	if manifest.SchemaVersion != 1 {
		return nil, manifest, fmt.Errorf("unsupported CSCA manifest schema version %d", manifest.SchemaVersion)
	}
	if manifest.Sequence == 0 || manifest.Sequence < minimumSequence {
		return nil, manifest, fmt.Errorf("CSCA manifest sequence %d is below required minimum %d", manifest.Sequence, minimumSequence)
	}
	if manifest.IssuedAt <= 0 || manifest.ExpiresAt <= manifest.IssuedAt {
		return nil, manifest, errors.New("invalid CSCA manifest validity interval")
	}
	unixNow := now.Unix()
	if unixNow < manifest.IssuedAt || unixNow >= manifest.ExpiresAt {
		return nil, manifest, errors.New("CSCA manifest is not currently valid")
	}
	expectedDigest, err := hex.DecodeString(manifest.BundleSHA256)
	if err != nil || len(expectedDigest) != sha256.Size {
		return nil, manifest, errors.New("invalid CSCA bundle SHA-256 digest")
	}
	actualDigest := sha256.Sum256(bundleDER)
	if !equalBytes(actualDigest[:], expectedDigest) {
		return nil, manifest, errors.New("CSCA bundle digest mismatch")
	}
	pool, err := newExplicitCscaCertPool(bundleDER)
	if err != nil {
		return nil, manifest, fmt.Errorf("parse authenticated CSCA bundle: %w", err)
	}
	return pool, manifest, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
