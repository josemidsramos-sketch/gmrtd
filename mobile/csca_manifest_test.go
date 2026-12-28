package mobile

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func signedTestBundle(t *testing.T, sequence uint64, issuedAt, expiresAt time.Time) ([]byte, []byte, []byte, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	bundle := testCSCACertificateDER(t)
	digest := sha256.Sum256(bundle)
	manifest := SignedCscaManifest{
		SchemaVersion: 1,
		Sequence:      sequence,
		IssuedAt:      issuedAt.Unix(),
		ExpiresAt:     expiresAt.Unix(),
		BundleSHA256:  hex.EncodeToString(digest[:]),
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	return raw, ed25519.Sign(priv, raw), bundle, pub, priv
}

func TestVerifyAndBuildCscaPoolAcceptsValidSignedBundle(t *testing.T) {
	now := time.Now()
	raw, sig, bundle, pub, _ := signedTestBundle(t, 7, now.Add(-time.Hour), now.Add(time.Hour))

	pool, manifest, err := VerifyAndBuildCscaPool(raw, sig, bundle, pub, 7, now)
	if err != nil {
		t.Fatalf("VerifyAndBuildCscaPool: %v", err)
	}
	if manifest.Sequence != 7 {
		t.Fatalf("sequence = %d, want 7", manifest.Sequence)
	}
	assertSingleExplicitCertificate(t, pool)
}

func TestVerifyAndBuildCscaPoolRejectsTamperedManifestAndBundle(t *testing.T) {
	now := time.Now()
	raw, sig, bundle, pub, _ := signedTestBundle(t, 7, now.Add(-time.Hour), now.Add(time.Hour))

	t.Run("manifest tampered", func(t *testing.T) {
		tampered := append([]byte(nil), raw...)
		tampered[len(tampered)-2] ^= 1
		if _, _, err := VerifyAndBuildCscaPool(tampered, sig, bundle, pub, 1, now); err == nil {
			t.Fatal("expected signature failure")
		}
	})

	t.Run("bundle tampered", func(t *testing.T) {
		tampered := append([]byte(nil), bundle...)
		tampered[len(tampered)-1] ^= 1
		if _, _, err := VerifyAndBuildCscaPool(raw, sig, tampered, pub, 1, now); err == nil {
			t.Fatal("expected digest failure")
		}
	})
}

func TestVerifyAndBuildCscaPoolRejectsWrongKeyExpiredAndRollback(t *testing.T) {
	now := time.Now()
	raw, sig, bundle, pub, _ := signedTestBundle(t, 7, now.Add(-2*time.Hour), now.Add(-time.Hour))

	t.Run("expired", func(t *testing.T) {
		if _, _, err := VerifyAndBuildCscaPool(raw, sig, bundle, pub, 1, now); err == nil {
			t.Fatal("expected expired manifest rejection")
		}
	})

	raw, sig, bundle, pub, _ = signedTestBundle(t, 7, now.Add(-time.Hour), now.Add(time.Hour))
	t.Run("rollback", func(t *testing.T) {
		if _, _, err := VerifyAndBuildCscaPool(raw, sig, bundle, pub, 8, now); err == nil {
			t.Fatal("expected rollback rejection")
		}
	})

	t.Run("wrong publisher key", func(t *testing.T) {
		wrong, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := VerifyAndBuildCscaPool(raw, sig, bundle, wrong, 1, now); err == nil {
			t.Fatal("expected signature rejection")
		}
	})
}

func TestVerifyAndBuildCscaPoolRejectsUnknownFieldsAndTrailingJSON(t *testing.T) {
	now := time.Now()
	raw, _, bundle, pub, priv := signedTestBundle(t, 7, now.Add(-time.Hour), now.Add(time.Hour))

	t.Run("unknown field", func(t *testing.T) {
		var manifest map[string]any
		if err := json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		manifest["unexpected"] = true
		altered, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(priv, altered)
		if _, _, err := VerifyAndBuildCscaPool(altered, signature, bundle, pub, 1, now); err == nil {
			t.Fatal("expected unknown field rejection")
		}
	})

	t.Run("trailing JSON", func(t *testing.T) {
		altered := append(append([]byte(nil), raw...), []byte("{}")...)
		signature := ed25519.Sign(priv, altered)
		if _, _, err := VerifyAndBuildCscaPool(altered, signature, bundle, pub, 1, now); err == nil {
			t.Fatal("expected trailing JSON rejection")
		}
	})
}

func TestVerifyAndBuildCscaPoolRejectsNonCanonicalJSON(t *testing.T) {
	now := time.Now()
	raw, _, bundle, pub, priv := signedTestBundle(t, 7, now.Add(-time.Hour), now.Add(time.Hour))
	nonCanonical := append([]byte(nil), raw...)
	nonCanonical = append([]byte(`{"schemaVersion":1,`), nonCanonical[1:]...)
	signature := ed25519.Sign(priv, nonCanonical)
	if _, _, err := VerifyAndBuildCscaPool(nonCanonical, signature, bundle, pub, 1, now); err == nil {
		t.Fatal("expected non-canonical JSON rejection")
	}
}
