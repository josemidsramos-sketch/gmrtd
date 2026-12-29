package cms

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"testing"
	"time"
)

func TestVerifyAndEvaluateOCSPResponseWithCRLAcceptsDelegatedResponder(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-delegated-integrated-issuer", nil, cscaCAOptions(1))
	targetFixture := makeCscaTestCert(t, "ocsp-delegated-integrated-target", &issuerFixture, cscaTestOptions{
		isCA:     false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	responderFixture := makeDelegatedOCSPTestCert(
		t,
		issuerFixture,
		true,
		x509.KeyUsageDigitalSignature,
		false,
		false,
	)

	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	responderCerts, err := ParseCertificates(responderFixture.der)
	if err != nil || len(responderCerts) != 1 {
		t.Fatalf("parse delegated responder: %v", err)
	}

	// Rebuild ResponseData with the delegated responder's byName identifier,
	// then sign it with the delegated responder key (not the issuer key).
	data := basic.TBSResponseData
	data.Raw = nil
	var subjectName asn1.RawValue
	if rest, err := asn1.Unmarshal(responderFixture.cert.RawSubject, &subjectName); err != nil || len(rest) != 0 {
		t.Fatalf("parse delegated responder subject: %v", err)
	}
	data.ResponderID = asn1.RawValue{
		Class:      asn1.ClassContextSpecific,
		Tag:        1,
		IsCompound: true,
		Bytes:      subjectName.Bytes,
	}
	dataDER, err := asn1.Marshal(data)
	if err != nil {
		t.Fatalf("marshal delegated ResponseData: %v", err)
	}
	digest := sha256.Sum256(dataDER)
	signature, err := ecdsa.SignASN1(rand.Reader, responderFixture.key, digest[:])
	if err != nil {
		t.Fatalf("sign delegated OCSP response: %v", err)
	}
	var parsedData OCSPResponseData
	if rest, err := asn1.Unmarshal(dataDER, &parsedData); err != nil || len(rest) != 0 {
		t.Fatalf("parse delegated ResponseData: %v", err)
	}
	basic.TBSResponseData = parsedData
	basic.Signature = asn1.BitString{
		Bytes:     signature,
		BitLength: len(signature) * 8,
	}

	goodCRL := createTestCRL(t, issuerFixture, nil, cscaTestTime.Add(time.Hour))
	status, err := VerifyAndEvaluateOCSPResponseWithCRL(
		cscaConfig(),
		basic,
		&target[0],
		&issuer[0],
		&responderCerts[0],
		cscaTestTime,
		goodCRL,
	)
	if err != nil || status != OCSPStatusGood {
		t.Fatalf("expected authenticated good status from delegated responder, got status=%q err=%v", status, err)
	}

	// The same authenticated response must fail closed when its issuer CRL
	// revokes the delegated responder certificate.
	revokedCRL := createTestCRL(
		t,
		issuerFixture,
		responderCerts[0].TbsCertificate.SerialNumber,
		cscaTestTime.Add(time.Hour),
	)
	status, err = VerifyAndEvaluateOCSPResponseWithCRL(
		cscaConfig(),
		basic,
		&target[0],
		&issuer[0],
		&responderCerts[0],
		cscaTestTime,
		revokedCRL,
	)
	if err == nil || status != OCSPStatusUnknown {
		t.Fatalf("revoked delegated responder was accepted: status=%q err=%v", status, err)
	}

	// A CRL is valid only at the supplied reference time; a stale CRL must
	// not authorize the delegated responder.
	staleCRL := createTestCRL(t, issuerFixture, nil, cscaTestTime.Add(-time.Second))
	status, err = VerifyAndEvaluateOCSPResponseWithCRL(
		cscaConfig(),
		basic,
		&target[0],
		&issuer[0],
		&responderCerts[0],
		cscaTestTime,
		staleCRL,
	)
	if err == nil || status != OCSPStatusUnknown {
		t.Fatalf("stale issuer CRL authorized delegated responder: status=%q err=%v", status, err)
	}
}
