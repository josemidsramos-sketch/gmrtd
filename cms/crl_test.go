package cms

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func createTestCRL(t *testing.T, root cscaTestCert, revokedSerial *big.Int, nextUpdate time.Time) []byte {
	t.Helper()
	entries := []x509.RevocationListEntry{}
	if revokedSerial != nil {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: revokedSerial,
			RevocationTime: cscaTestTime.Add(-time.Minute),
		})
	}
	return createTestCRLWithEntries(t, root, entries, nextUpdate)
}

func createTestCRLWithEntries(t *testing.T, root cscaTestCert, entries []x509.RevocationListEntry, nextUpdate time.Time) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(11),
		ThisUpdate: cscaTestTime.Add(-time.Hour),
		NextUpdate: nextUpdate,
		RevokedCertificateEntries: entries,
	}, root.cert, root.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func parsedTestIssuer(t *testing.T, root cscaTestCert) *Certificate {
	t.Helper()
	certs, err := ParseCertificates(root.der)
	if err != nil {
		t.Fatal(err)
	}
	return &certs[0]
}

func TestVerifyCertificateRevocationGoodAndRevoked(t *testing.T) {
	root := makeCscaTestCert(t, "crl-verify-root", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	cfg := cscaConfig()
	der := createTestCRL(t, root, big.NewInt(42), cscaTestTime.Add(time.Hour))

	status, err := VerifyCertificateRevocation(cfg, der, issuer, big.NewInt(99))
	if err != nil || status != CRLStatusGood {
		t.Fatalf("expected good, got status=%q err=%v", status, err)
	}
	status, err = VerifyCertificateRevocation(cfg, der, issuer, big.NewInt(42))
	if err != nil || status != CRLStatusRevoked {
		t.Fatalf("expected revoked, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsTamperedSignature(t *testing.T) {
	root := makeCscaTestCert(t, "crl-tamper-root", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	der := createTestCRL(t, root, nil, cscaTestTime.Add(time.Hour))
	der[len(der)-1] ^= 0x01

	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected unknown and signature/parse error, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsExpiredCRL(t *testing.T) {
	root := makeCscaTestCert(t, "crl-expired-root", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	der := createTestCRL(t, root, nil, cscaTestTime.Add(-time.Minute))

	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected expired CRL rejection, got status=%q err=%v", status, err)
	}
}


func TestVerifyCertificateRevocationRejectsWrongIssuer(t *testing.T) {
	root := makeCscaTestCert(t, "crl-right-issuer", nil, cscaCAOptions(1))
	other := makeCscaTestCert(t, "crl-wrong-issuer", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, other)
	der := createTestCRL(t, root, nil, cscaTestTime.Add(time.Hour))

	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected issuer mismatch rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsAKIMismatch(t *testing.T) {
	root := makeCscaTestCert(t, "crl-aki-issuer", nil, cscaCAOptions(1))
	other := makeCscaTestCert(t, "crl-aki-issuer", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, other)
	der := createTestCRL(t, root, nil, cscaTestTime.Add(time.Hour))

	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected AKI mismatch rejection, got status=%q err=%v", status, err)
	}
}

func TestValidateUniqueExtensionsRejectsDuplicateOID(t *testing.T) {
	ext := Extensions{
		{ObjectId: asn1.ObjectIdentifier{2, 5, 29, 35}},
		{ObjectId: asn1.ObjectIdentifier{2, 5, 29, 35}},
	}
	if err := validateUniqueExtensions(ext, "CRL"); err == nil {
		t.Fatal("expected duplicate CRL extension to be rejected")
	}
}

func TestValidateUniqueExtensionsAcceptsDistinctOIDs(t *testing.T) {
	ext := Extensions{
		{ObjectId: asn1.ObjectIdentifier{2, 5, 29, 35}},
		{ObjectId: asn1.ObjectIdentifier{2, 5, 29, 20}},
	}
	if err := validateUniqueExtensions(ext, "CRL"); err != nil {
		t.Fatalf("expected distinct CRL extensions to be accepted: %v", err)
	}
}

func TestVerifyCertificateRevocationRejectsDuplicateSerial(t *testing.T) {
	root := makeCscaTestCert(t, "crl-duplicate-serial", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	entries := []x509.RevocationListEntry{
		{SerialNumber: big.NewInt(42), RevocationTime: cscaTestTime.Add(-time.Minute)},
		{SerialNumber: big.NewInt(42), RevocationTime: cscaTestTime.Add(-2 * time.Minute)},
	}
	der := createTestCRLWithEntries(t, root, entries, cscaTestTime.Add(time.Hour))
	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected duplicate serial rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsFutureRevocationTime(t *testing.T) {
	root := makeCscaTestCert(t, "crl-future-revocation", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	entries := []x509.RevocationListEntry{
		{SerialNumber: big.NewInt(42), RevocationTime: cscaTestTime.Add(time.Hour)},
	}
	der := createTestCRLWithEntries(t, root, entries, cscaTestTime.Add(2*time.Hour))
	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected future revocation time rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsNonCAIssuer(t *testing.T) {
	issuerCert := makeCscaTestCert(t, "crl-non-ca-issuer", nil, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageCRLSign,
	})
	issuer := parsedTestIssuer(t, issuerCert)
	der := createTestCRL(t, issuerCert, nil, cscaTestTime.Add(time.Hour))
	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected non-CA issuer rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsExpiredIssuer(t *testing.T) {
	issuerCert := makeCscaTestCert(t, "crl-expired-issuer", nil, cscaTestOptions{
		isCA: true,
		keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		maxPathLen: 0,
		maxPathLenZero: true,
		expired: true,
	})
	issuer := parsedTestIssuer(t, issuerCert)
	der := createTestCRL(t, issuerCert, nil, cscaTestTime.Add(time.Hour))
	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected expired issuer rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsNonPositiveSerial(t *testing.T) {
	root := makeCscaTestCert(t, "crl-invalid-query-serial", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	der := createTestCRL(t, root, nil, cscaTestTime.Add(time.Hour))
	status, err := VerifyCertificateRevocation(cscaConfig(), der, issuer, big.NewInt(0))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected non-positive serial rejection, got status=%q err=%v", status, err)
	}
}

func TestVerifyCertificateRevocationRejectsAtNextUpdateBoundary(t *testing.T) {
	root := makeCscaTestCert(t, "crl-next-update-boundary", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	nextUpdate := cscaTestTime.Add(time.Hour)
	der := createTestCRL(t, root, nil, nextUpdate)
	cfg := cscaConfig()
	cfg.ReferenceTime = &nextUpdate

	status, err := VerifyCertificateRevocation(cfg, der, issuer, big.NewInt(42))
	if err == nil || status != CRLStatusUnknown {
		t.Fatalf("expected CRL to be expired at nextUpdate, got status=%q err=%v", status, err)
	}
}
