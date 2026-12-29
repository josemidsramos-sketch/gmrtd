package cms

import (
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestParseCertificateRevocationList(t *testing.T) {
	root := makeCscaTestCert(t, "crl-root", nil, cscaCAOptions(1))
	template := &x509.RevocationList{
		Number: big.NewInt(7),
		ThisUpdate: cscaTestTime.Add(-time.Hour),
		NextUpdate: cscaTestTime.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(42), RevocationTime: cscaTestTime.Add(-time.Minute)},
		},
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, root.cert, root.key)
	if err != nil { t.Fatal(err) }
	parsed, err := ParseCertificateRevocationList(der)
	if err != nil { t.Fatalf("ParseCertificateRevocationList: %v", err) }
	if parsed.TBSCertList.NextUpdate == nil { t.Fatal("expected nextUpdate") }
	if len(parsed.TBSCertList.RevokedCertificates) != 1 { t.Fatalf("got %d revoked entries", len(parsed.TBSCertList.RevokedCertificates)) }
	if parsed.TBSCertList.RevokedCertificates[0].SerialNumber.Cmp(big.NewInt(42)) != 0 {
		t.Fatal("revoked serial was not preserved")
	}
}

func TestParseCertificateRevocationListRejectsTrailingData(t *testing.T) {
	root := makeCscaTestCert(t, "crl-root-trailing", nil, cscaCAOptions(1))
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(8), ThisUpdate: cscaTestTime.Add(-time.Hour), NextUpdate: cscaTestTime.Add(time.Hour),
	}, root.cert, root.key)
	if err != nil { t.Fatal(err) }
	der = append(der, 0x00)
	if _, err := ParseCertificateRevocationList(der); err == nil { t.Fatal("expected trailing data rejection") }
}

func TestVerifyCertificateRevocationRequiresExplicitReferenceTime(t *testing.T) {
	root := makeCscaTestCert(t, "crl-root-time", nil, cscaCAOptions(1))
	issuer, err := ParseCertificates(root.der)
	if err != nil { t.Fatal(err) }
	cfg := NewDefaultCMSConfig()
	if _, err := VerifyCertificateRevocation(cfg, []byte{0x30, 0x00}, &issuer[0], big.NewInt(42)); err == nil {
		t.Fatal("expected explicit reference time rejection")
	}
}
