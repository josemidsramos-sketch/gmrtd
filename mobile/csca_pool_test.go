package mobile

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/gmrtd/gmrtd/cms"
)

func testCSCACertificateDER(t *testing.T) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Synthetic Test CSCA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

func assertSingleExplicitCertificate(t *testing.T, pool cms.CertPool) {
	t.Helper()
	generic, ok := pool.(*cms.GenericCertPool)
	if !ok {
		t.Fatalf("pool type = %T, want *cms.GenericCertPool", pool)
	}
	if got := generic.Count(); got != 1 {
		t.Fatalf("pool contains %d certificates, want 1", got)
	}
}

func TestNewReaderWithCscaCertificates(t *testing.T) {
	der := testCSCACertificateDER(t)
	got, err := NewReaderWithCscaCertificates(nil, nil, der)
	if err != nil {
		t.Fatalf("NewReaderWithCscaCertificates: %v", err)
	}
	if got.cscaCertPool == nil {
		t.Fatal("explicit CSCA pool is nil")
	}
	assertSingleExplicitCertificate(t, got.cscaCertPool)
}

func TestNewVerifierWithCscaCertificates(t *testing.T) {
	der := testCSCACertificateDER(t)
	got, err := NewVerifierWithCscaCertificates(der)
	if err != nil {
		t.Fatalf("NewVerifierWithCscaCertificates: %v", err)
	}
	if got.cscaCertPool == nil {
		t.Fatal("explicit CSCA pool is nil")
	}
	assertSingleExplicitCertificate(t, got.cscaCertPool)
}

func TestExplicitCscaConstructorsRejectEmptyAndMalformedDER(t *testing.T) {
	tests := []struct {
		name string
		der  []byte
	}{
		{name: "empty", der: nil},
		{name: "malformed", der: []byte{0x30, 0x01, 0xff}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewReaderWithCscaCertificates(nil, nil, tc.der); err == nil {
				t.Fatal("NewReaderWithCscaCertificates expected an error")
			}
			if _, err := NewVerifierWithCscaCertificates(tc.der); err == nil {
				t.Fatal("NewVerifierWithCscaCertificates expected an error")
			}
		})
	}
}

func TestExplicitCscaPoolDoesNotDependOnCallerBufferAfterConstruction(t *testing.T) {
	der := testCSCACertificateDER(t)
	reader, err := NewReaderWithCscaCertificates(nil, nil, der)
	if err != nil {
		t.Fatalf("NewReaderWithCscaCertificates: %v", err)
	}

	// The constructor parses the DER immediately; later caller mutation must not
	// change the already-created pool.
	for i := range der {
		der[i] = 0
	}
	assertSingleExplicitCertificate(t, reader.cscaCertPool)
}

func TestResolveCscaCertPoolDoesNotCallFallbackForExplicitPool(t *testing.T) {
	der := testCSCACertificateDER(t)
	explicit, err := newExplicitCscaCertPool(der)
	if err != nil {
		t.Fatalf("newExplicitCscaCertPool: %v", err)
	}

	fallbackCalled := false
	got, err := resolveCscaCertPool(explicit, func() (cms.CertPool, error) {
		fallbackCalled = true
		return nil, nil
	})
	if err != nil {
		t.Fatalf("resolveCscaCertPool: %v", err)
	}
	if fallbackCalled {
		t.Fatal("fallback loader was called for an explicit CSCA pool")
	}
	if got != explicit {
		t.Fatal("resolveCscaCertPool did not return the explicit pool")
	}
}

func TestResolveCscaCertPoolUsesFallbackOnlyWhenExplicitPoolIsNil(t *testing.T) {
	expected, err := newExplicitCscaCertPool(testCSCACertificateDER(t))
	if err != nil {
		t.Fatalf("newExplicitCscaCertPool: %v", err)
	}

	fallbackCalled := false
	got, err := resolveCscaCertPool(nil, func() (cms.CertPool, error) {
		fallbackCalled = true
		return expected, nil
	})
	if err != nil {
		t.Fatalf("resolveCscaCertPool: %v", err)
	}
	if !fallbackCalled {
		t.Fatal("fallback loader was not called for a nil explicit pool")
	}
	if got != expected {
		t.Fatal("resolveCscaCertPool did not return the fallback pool")
	}
}
