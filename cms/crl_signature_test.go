package cms

import (
	"encoding/asn1"
	"testing"
	"time"
)

func TestParseCertificateRevocationListRejectsUnusedSignatureBits(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "crl-unused-signature-bits", nil, cscaCAOptions(1))
	der := createTestCRL(t, issuerFixture, nil, cscaTestTime.Add(time.Hour))

	var crl CertificateRevocationList
	if rest, err := asn1.Unmarshal(der, &crl); err != nil || len(rest) != 0 {
		t.Fatalf("parse CRL fixture: %v", err)
	}
	crl.Raw = nil
	if crl.SignatureValue.BitLength < 2 {
		t.Fatal("test CRL signature is too short to alter its bit length")
	}
	crl.SignatureValue.BitLength--
	malformedDER, err := asn1.Marshal(crl)
	if err != nil {
		t.Fatalf("marshal malformed CRL: %v", err)
	}

	if _, err := ParseCertificateRevocationList(malformedDER); err == nil {
		t.Fatal("CRL signature with unused bits was accepted")
	}
}
