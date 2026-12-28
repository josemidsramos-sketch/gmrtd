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
)

func makeProfileTestCertificate(t *testing.T, notBefore, notAfter time.Time, usage x509.KeyUsage, country string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	ski := []byte{1, 2, 3, 4}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Profile Test CSCA", Country: []string{country}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              usage,
		SubjectKeyId:          ski,
		AuthorityKeyId:        ski,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

func TestAssessCscaCertificatesAcceptsProfileCandidate(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	der := makeProfileTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour), x509.KeyUsageCertSign|x509.KeyUsageCRLSign, "US")

	got, err := AssessCscaCertificates(der, now)
	if err != nil {
		t.Fatalf("AssessCscaCertificates: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("assessment count = %d, want 1", len(got))
	}
	if !got[0].AcceptedProfile {
		t.Fatalf("valid synthetic profile rejected: %v", got[0].Findings)
	}
	if got[0].Country != "US" {
		t.Fatalf("country = %q, want US", got[0].Country)
	}
	if got[0].Kind != "self-issued-csca-candidate" {
		t.Fatalf("kind = %q", got[0].Kind)
	}
}

func TestAssessCscaCertificatesRejectsMissingCrlSignAndInvalidCountry(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	der := makeProfileTestCertificate(t, now.Add(-time.Hour), now.Add(time.Hour), x509.KeyUsageCertSign, "USA")

	got, err := AssessCscaCertificates(der, now)
	if err != nil {
		t.Fatalf("AssessCscaCertificates: %v", err)
	}
	if got[0].AcceptedProfile {
		t.Fatal("certificate missing cRLSign and with invalid country was accepted")
	}
	if len(got[0].Findings) < 2 {
		t.Fatalf("findings = %v, want at least two policy findings", got[0].Findings)
	}
}

func TestAssessCscaCertificatesChecksReferenceTime(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	der := makeProfileTestCertificate(t, now.Add(-3*time.Hour), now.Add(-time.Hour), x509.KeyUsageCertSign|x509.KeyUsageCRLSign, "US")

	got, err := AssessCscaCertificates(der, now)
	if err != nil {
		t.Fatalf("AssessCscaCertificates: %v", err)
	}
	if got[0].AcceptedProfile {
		t.Fatal("expired certificate was accepted")
	}
}

func TestAssessCscaCertificatesRequiresInputAndReferenceTime(t *testing.T) {
	if _, err := AssessCscaCertificates(nil, time.Now()); err == nil {
		t.Fatal("expected empty input to fail")
	}
	if _, err := AssessCscaCertificates(testCSCACertificateDER(t), time.Time{}); err == nil {
		t.Fatal("expected zero reference time to fail")
	}
}
