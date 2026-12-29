package cms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func makeSignedTestBasicOCSP(t *testing.T, responder cscaTestCert) *BasicOCSPResponse {
	t.Helper()
	var subjectName asn1.RawValue
	if rest, err := asn1.Unmarshal(responder.cert.RawSubject, &subjectName); err != nil || len(rest) != 0 || subjectName.Tag != asn1.TagSequence {
		t.Fatalf("parse responder subject name: %v", err)
	}
	// ResponderID.byName is [1] Name with IMPLICIT tagging, so its
	// contents are the RDNSequence members, not a nested SEQUENCE TLV.
	responderID := asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 1,
		IsCompound: true,
		Bytes: subjectName.Bytes,
	}
	data := OCSPResponseData{
		ResponderID: responderID,
		ProducedAt: cscaTestTime,
		Responses: []OCSPSingleResponse{{
			CertID: OCSPCertID{
				HashAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				IssuerNameHash: []byte{1},
				IssuerKeyHash: []byte{2},
				SerialNumber: bigOneForOCSPTest(),
			},
			CertStatus: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0},
			ThisUpdate: cscaTestTime,
		}},
	}
	dataDER, err := asn1.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(dataDER)
	sig, err := ecdsa.SignASN1(rand.Reader, responder.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var parsed OCSPResponseData
	if rest, err := asn1.Unmarshal(dataDER, &parsed); err != nil || len(rest) != 0 {
		t.Fatalf("parse response data: %v", err)
	}
	return &BasicOCSPResponse{
		TBSResponseData: parsed,
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		Signature: asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}
}

func bigOneForOCSPTest() *big.Int { return big.NewInt(1) }

func TestAuthorizeOCSPResponderRejectsCertificatesWithoutRawDER(t *testing.T) {
	fixture := makeCscaTestCert(t, "ocsp-missing-raw", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(fixture.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse issuer certificate: %v", err)
	}
	responder := parsed[0]
	issuer := parsed[0]
	responder.Raw = nil
	issuer.Raw = nil
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder, &issuer, cscaTestTime); err == nil {
		t.Fatal("certificates without original DER were accepted as identical issuer/responder")
	}
}

func TestAuthorizeOCSPResponderAllowsTrustedIssuerAndChecksValidity(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-trusted-issuer", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse issuer certificate: %v", err)
	}
	if err := AuthorizeOCSPResponder(cscaConfig(), &parsed[0], &parsed[0], cscaTestTime); err != nil {
		t.Fatalf("trusted issuer should be authorized as its own responder: %v", err)
	}
	expiredReference := cscaTestTime.AddDate(100, 0, 0)
	if err := AuthorizeOCSPResponder(cscaConfig(), &parsed[0], &parsed[0], expiredReference); err == nil {
		t.Fatal("issuer responder outside its validity period was accepted")
	}
}

func TestVerifyOCSPResponseSignatureAndResponderID(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-responder", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	basic := makeSignedTestBasicOCSP(t, responder)
	if err := VerifyOCSPResponseSignature(cscaConfig(), basic, &parsed[0]); err != nil {
		t.Fatalf("valid OCSP signature rejected: %v", err)
	}
	basic.Signature.Bytes[0] ^= 0x01
	if err := VerifyOCSPResponseSignature(cscaConfig(), basic, &parsed[0]); err == nil {
		t.Fatal("tampered OCSP signature was accepted")
	}
}

func TestVerifyOCSPResponseSignatureRejectsTamperedResponseData(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-tampered-response-data", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	basic := makeSignedTestBasicOCSP(t, responder)
	if len(basic.TBSResponseData.Raw) == 0 {
		t.Fatal("test fixture has no original ResponseData DER")
	}
	basic.TBSResponseData.Raw = append([]byte(nil), basic.TBSResponseData.Raw...)
	basic.TBSResponseData.Raw[len(basic.TBSResponseData.Raw)-1] ^= 0x01
	if err := VerifyOCSPResponseSignature(cscaConfig(), basic, &parsed[0]); err == nil {
		t.Fatal("tampered ResponseData was accepted")
	}
}

func TestVerifyOCSPResponseSignatureRejectsUnusedSignatureBits(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-unused-signature-bits", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	basic := makeSignedTestBasicOCSP(t, responder)
	basic.Signature.BitLength--
	if err := VerifyOCSPResponseSignature(cscaConfig(), basic, &parsed[0]); err == nil {
		t.Fatal("OCSP signature with unused bits was accepted")
	}
}

func TestMatchOCSPResponderIDRejectsDifferentCertificate(t *testing.T) {
	first := makeCscaTestCert(t, "ocsp-first", nil, cscaCAOptions(0))
	second := makeCscaTestCert(t, "ocsp-second", nil, cscaCAOptions(0))
	firstParsed, err := ParseCertificates(first.der)
	if err != nil { t.Fatal(err) }
	secondParsed, err := ParseCertificates(second.der)
	if err != nil { t.Fatal(err) }
	basic := makeSignedTestBasicOCSP(t, first)
	ok, err := MatchOCSPResponderID(cscaConfig(), basic.TBSResponseData.ResponderID, &secondParsed[0])
	if err != nil || ok {
		t.Fatalf("different responder certificate matched: ok=%v err=%v", ok, err)
	}
	ok, err = MatchOCSPResponderID(cscaConfig(), basic.TBSResponseData.ResponderID, &firstParsed[0])
	if err != nil || !ok {
		t.Fatalf("matching responder certificate did not match: ok=%v err=%v", ok, err)
	}
}


func TestMatchOCSPResponderIDByKey(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-bykey", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	keyHash := sha1.Sum(parsed[0].TbsCertificate.SubjectPublicKeyInfo.SubjectPublicKey.Bytes)
	id := asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 2,
		IsCompound: false,
		Bytes: keyHash[:],
	}
	ok, err := MatchOCSPResponderID(cscaConfig(), id, &parsed[0])
	if err != nil || !ok {
		t.Fatalf("valid implicit byKey hash did not match: ok=%v err=%v", ok, err)
	}
	wrong := append([]byte(nil), keyHash[:]...)
	wrong[0] ^= 0xff
	id.Bytes = wrong
	ok, err = MatchOCSPResponderID(cscaConfig(), id, &parsed[0])
	if err != nil || ok {
		t.Fatalf("wrong byKey hash matched: ok=%v err=%v", ok, err)
	}
	id.Bytes = []byte{1, 2, 3}
	if _, err := MatchOCSPResponderID(cscaConfig(), id, &parsed[0]); err == nil {
		t.Fatal("malformed byKey hash length was accepted")
	}
}


func TestParseOCSPResponsePreservesImplicitByKey(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-wire-bykey", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	keyHash := sha1.Sum(parsed[0].TbsCertificate.SubjectPublicKeyInfo.SubjectPublicKey.Bytes)
	data := OCSPResponseData{
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: keyHash[:]},
		ProducedAt: cscaTestTime,
		Responses: []OCSPSingleResponse{{
			CertID: OCSPCertID{
				HashAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				IssuerNameHash: []byte{1}, IssuerKeyHash: []byte{2}, SerialNumber: big.NewInt(1),
			},
			CertStatus: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0},
			ThisUpdate: cscaTestTime,
		}},
	}
	dataDER, err := asn1.Marshal(data)
	if err != nil { t.Fatal(err) }
	basicDER, err := asn1.Marshal(struct {
		TBSResponseData asn1.RawValue
		SignatureAlgorithm AlgorithmIdentifier
		Signature asn1.BitString
	}{asn1.RawValue{FullBytes: dataDER}, AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}}, asn1.BitString{Bytes: []byte{1}, BitLength: 8}})
	if err != nil { t.Fatal(err) }
	outerDER, err := asn1.Marshal(OCSPResponse{Status: 0, ResponseBytes: &OCSPResponseBytes{ResponseType: oidOCSPBasicResponse, Response: basicDER}})
	if err != nil { t.Fatal(err) }
	_, basic, err := ParseOCSPResponse(outerDER)
	if err != nil { t.Fatalf("parse OCSP response with byKey: %v", err) }
	if basic.TBSResponseData.ResponderID.IsCompound {
		t.Fatal("parsed byKey ResponderID must be primitive")
	}
	ok, err := MatchOCSPResponderID(cscaConfig(), basic.TBSResponseData.ResponderID, &parsed[0])
	if err != nil || !ok {
		t.Fatalf("parsed byKey did not match responder certificate: ok=%v err=%v", ok, err)
	}
}


func makeDelegatedOCSPTestCert(t *testing.T, issuer cscaTestCert, includeOCSPSigningEKU bool, keyUsage x509.KeyUsage, notYetValid, expired bool) cscaTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil { t.Fatal(err) }
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{Country: []string{"US"}, Organization: []string{"I AM AI.2 Test"}, CommonName: "delegated-ocsp-responder"},
		NotBefore: cscaTestTime.Add(-time.Hour),
		NotAfter: cscaTestTime.Add(time.Hour),
		BasicConstraintsValid: true,
		KeyUsage: keyUsage,
		SubjectKeyId: []byte{0x31, 0x32, 0x33, 0x34},
		AuthorityKeyId: issuer.cert.SubjectKeyId,
	}
	if includeOCSPSigningEKU { template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning} }
	if notYetValid {
		template.NotBefore = cscaTestTime.Add(time.Hour)
		template.NotAfter = cscaTestTime.Add(2 * time.Hour)
	}
	if expired {
		template.NotBefore = cscaTestTime.Add(-3 * time.Hour)
		template.NotAfter = cscaTestTime.Add(-time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer.cert, &key.PublicKey, issuer.key)
	if err != nil { t.Fatal(err) }
	parsed, err := x509.ParseCertificate(der)
	if err != nil { t.Fatal(err) }
	return cscaTestCert{der: der, cert: parsed, key: key}
}

func TestAuthorizeOCSPResponderAcceptsDirectlyDelegatedResponder(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-issuer", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, false, false)
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 { t.Fatalf("parse issuer certificate: %v", err) }
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 { t.Fatalf("parse delegated responder certificate: %v", err) }
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &issuer[0], cscaTestTime); err != nil {
		t.Fatalf("valid directly delegated OCSP responder rejected: %v", err)
	}
}

func TestAuthorizeOCSPResponderRejectsDelegatedResponderWithoutOCSPSigningEKU(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-issuer-no-eku", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, false, x509.KeyUsageDigitalSignature, false, false)
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 { t.Fatalf("parse issuer certificate: %v", err) }
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 { t.Fatalf("parse delegated responder certificate: %v", err) }
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &issuer[0], cscaTestTime); err == nil {
		t.Fatal("delegated responder without id-kp-OCSPSigning was accepted")
	}
}

func TestAuthorizeOCSPResponderRejectsWrongIssuer(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-real-issuer", nil, cscaCAOptions(0))
	wrongIssuerFixture := makeCscaTestCert(t, "ocsp-unrelated-issuer", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, false, false)
	wrongIssuer, err := ParseCertificates(wrongIssuerFixture.der)
	if err != nil || len(wrongIssuer) != 1 { t.Fatalf("parse unrelated issuer certificate: %v", err) }
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 { t.Fatalf("parse delegated responder certificate: %v", err) }
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &wrongIssuer[0], cscaTestTime); err == nil {
		t.Fatal("delegated responder issued by an unrelated CA was accepted")
	}
}


func TestAuthorizeOCSPResponderRejectsDelegatedResponderWithoutDigitalSignatureUsage(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-issuer-no-ku", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageKeyEncipherment, false, false)
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 { t.Fatalf("parse issuer certificate: %v", err) }
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 { t.Fatalf("parse delegated responder certificate: %v", err) }
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &issuer[0], cscaTestTime); err == nil {
		t.Fatal("delegated responder without digitalSignature key usage was accepted")
	}
}

func TestAuthorizeOCSPResponderRejectsExpiredDelegatedResponder(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-issuer-expired-responder", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, false, true)
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 {
		t.Fatalf("parse issuer certificate: %v", err)
	}
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 {
		t.Fatalf("parse delegated responder certificate: %v", err)
	}
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &issuer[0], cscaTestTime); err == nil {
		t.Fatal("expired delegated responder was accepted")
	}
}

func TestAuthorizeOCSPResponderRejectsNotYetValidDelegatedResponder(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-issuer-future-responder", nil, cscaCAOptions(0))
	delegated := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, true, false)
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 { t.Fatalf("parse issuer certificate: %v", err) }
	responder, err := ParseCertificates(delegated.der)
	if err != nil || len(responder) != 1 { t.Fatalf("parse delegated responder certificate: %v", err) }
	if err := AuthorizeOCSPResponder(cscaConfig(), &responder[0], &issuer[0], cscaTestTime); err == nil {
		t.Fatal("not-yet-valid delegated responder was accepted")
	}
}


func TestVerifyOCSPResponseSignatureRequiresASN1Parser(t *testing.T) {
	responder := makeCscaTestCert(t, "ocsp-missing-parser", nil, cscaCAOptions(0))
	parsed, err := ParseCertificates(responder.der)
	if err != nil || len(parsed) != 1 {
		t.Fatalf("parse responder certificate: %v", err)
	}
	basic := makeSignedTestBasicOCSP(t, responder)
	config := cscaConfig()
	config.Parser = nil
	if err := VerifyOCSPResponseSignature(config, basic, &parsed[0]); err == nil {
		t.Fatal("OCSP signature verification accepted a config without an ASN.1 parser")
	}
}


// makeAuthenticatedOCSPFixture builds a complete issuer-signed OCSP response
// whose CertID and freshness fields match the supplied target certificate.
func makeAuthenticatedOCSPFixture(t *testing.T, issuerFixture, targetFixture cscaTestCert) (*BasicOCSPResponse, []Certificate, []Certificate) {
	t.Helper()
	issuer, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuer) != 1 {
		t.Fatalf("parse OCSP issuer: %v", err)
	}
	target, err := ParseCertificates(targetFixture.der)
	if err != nil || len(target) != 1 {
		t.Fatalf("parse OCSP target: %v", err)
	}
	nameHash := sha256.Sum256(issuer[0].TbsCertificate.Subject.FullBytes)
	keyHash := sha256.Sum256(issuer[0].TbsCertificate.SubjectPublicKeyInfo.SubjectPublicKey.Bytes)

	var subjectName asn1.RawValue
	if rest, err := asn1.Unmarshal(issuerFixture.cert.RawSubject, &subjectName); err != nil || len(rest) != 0 {
		t.Fatalf("parse OCSP issuer subject: %v", err)
	}
	data := OCSPResponseData{
		ResponderID: asn1.RawValue{
			Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true,
			Bytes: subjectName.Bytes,
		},
		ProducedAt: cscaTestTime,
		Responses: []OCSPSingleResponse{{
			CertID: OCSPCertID{
				HashAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				IssuerNameHash: nameHash[:],
				IssuerKeyHash: keyHash[:],
				SerialNumber: target[0].TbsCertificate.SerialNumber,
			},
			CertStatus: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0},
			ThisUpdate: cscaTestTime.Add(-time.Minute),
			NextUpdate: func() *time.Time { next := cscaTestTime.Add(time.Hour); return &next }(),
		}},
	}
	dataDER, err := asn1.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(dataDER)
	signature, err := ecdsa.SignASN1(rand.Reader, issuerFixture.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var parsedData OCSPResponseData
	if rest, err := asn1.Unmarshal(dataDER, &parsedData); err != nil || len(rest) != 0 {
		t.Fatalf("parse signed OCSP ResponseData: %v", err)
	}
	basic := &BasicOCSPResponse{
		TBSResponseData: parsedData,
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		Signature: asn1.BitString{Bytes: signature, BitLength: len(signature) * 8},
	}
	return basic, issuer, target
}

func TestVerifyAndEvaluateOCSPResponseAcceptsAuthenticatedGoodStatus(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrated-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err != nil || status != OCSPStatusGood {
		t.Fatalf("expected authenticated good status, got status=%q err=%v", status, err)
	}
}

func TestVerifyAndEvaluateOCSPResponseRejectsTamperedSignature(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-tampered-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrated-tampered-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	basic.Signature.Bytes[0] ^= 0x01
	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err == nil || status != OCSPStatusUnknown {
		t.Fatalf("tampered signature was not rejected: status=%q err=%v", status, err)
	}
}

func TestVerifyAndEvaluateOCSPResponseUsesSignedResponseData(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrity-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrity-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)

	// The signed DER still says "good". Mutating the exported decoded struct
	// must not change the status evaluated by the authenticated entry point.
	basic.TBSResponseData.Responses[0].CertStatus = asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 2,
	}
	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err != nil || status != OCSPStatusGood {
		t.Fatalf("authenticated evaluation did not use signed ResponseData: status=%q err=%v", status, err)
	}
}

func TestVerifyAndEvaluateOCSPResponseRejectsTamperedSignedResponseData(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-response-data-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrated-response-data-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	basic.TBSResponseData.Raw = append([]byte(nil), basic.TBSResponseData.Raw...)
	basic.TBSResponseData.Raw[len(basic.TBSResponseData.Raw)-1] ^= 0x01

	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err == nil || status != OCSPStatusUnknown {
		t.Fatalf("tampered signed ResponseData was not rejected: status=%q err=%v", status, err)
	}
}

// resignAuthenticatedOCSPFixture replaces the target CertStatus and signs the
// resulting DER again with the fixture issuer, keeping the end-to-end response
// cryptographically authenticated.
func resignAuthenticatedOCSPFixture(t *testing.T, basic *BasicOCSPResponse, issuerFixture cscaTestCert, status asn1.RawValue) {
	t.Helper()
	data := basic.TBSResponseData
	data.Raw = nil
	if len(data.Responses) != 1 {
		t.Fatalf("expected one SingleResponse, got %d", len(data.Responses))
	}
	data.Responses[0].Raw = nil
	data.Responses[0].CertStatus = status
	dataDER, err := asn1.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(dataDER)
	signature, err := ecdsa.SignASN1(rand.Reader, issuerFixture.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var parsed OCSPResponseData
	if rest, err := asn1.Unmarshal(dataDER, &parsed); err != nil || len(rest) != 0 {
		t.Fatalf("parse re-signed ResponseData: %v", err)
	}
	basic.TBSResponseData = parsed
	basic.Signature = asn1.BitString{Bytes: signature, BitLength: len(signature) * 8}
}

func TestVerifyAndEvaluateOCSPResponseAcceptsAuthenticatedRevokedStatus(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-revoked-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrated-revoked-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	revocationDER, err := asn1.Marshal(struct {
		RevocationTime time.Time
	}{RevocationTime: cscaTestTime.Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	var revokedInfo asn1.RawValue
	if rest, err := asn1.Unmarshal(revocationDER, &revokedInfo); err != nil || len(rest) != 0 {
		t.Fatalf("parse revoked fixture: %v", err)
	}
	resignedStatus := asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 1,
		IsCompound: true,
		Bytes: revokedInfo.Bytes,
	}
	resignAuthenticatedOCSPFixture(t, basic, issuerFixture, resignedStatus)

	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err != nil || status != OCSPStatusRevoked {
		t.Fatalf("expected authenticated revoked status, got status=%q err=%v", status, err)
	}
}

func TestVerifyAndEvaluateOCSPResponseReturnsAuthenticatedUnknownStatus(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-unknown-issuer", nil, cscaCAOptions(0))
	targetFixture := makeCscaTestCert(t, "ocsp-integrated-unknown-target", &issuerFixture, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	basic, issuer, target := makeAuthenticatedOCSPFixture(t, issuerFixture, targetFixture)
	resignAuthenticatedOCSPFixture(t, basic, issuerFixture, asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 2,
	})

	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &target[0], &issuer[0], &issuer[0], cscaTestTime)
	if err != nil || status != OCSPStatusUnknown {
		t.Fatalf("expected authenticated unknown status, got status=%q err=%v", status, err)
	}
}

func TestAuthorizeOCSPResponderWithCRLRequiresGoodIssuerCRL(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-crl-issuer", nil, cscaCAOptions(1))
	delegatedFixture := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, false, false)
	issuerCerts, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuerCerts) != 1 {
		t.Fatalf("parse issuer: %v", err)
	}
	responderCerts, err := ParseCertificates(delegatedFixture.der)
	if err != nil || len(responderCerts) != 1 {
		t.Fatalf("parse delegated responder: %v", err)
	}
	issuer, responder := &issuerCerts[0], &responderCerts[0]
	ref := cscaTestTime
	if err := AuthorizeOCSPResponderWithCRL(cscaConfig(), responder, issuer, ref, nil); err == nil {
		t.Fatal("delegated responder was accepted without issuer CRL")
	}

	goodCRL := createTestCRL(t, issuerFixture, nil, cscaTestTime.Add(time.Hour))
	if err := AuthorizeOCSPResponderWithCRL(cscaConfig(), responder, issuer, ref, goodCRL); err != nil {
		t.Fatalf("delegated responder with good issuer CRL rejected: %v", err)
	}

	revokedCRL := createTestCRL(t, issuerFixture, responder.TbsCertificate.SerialNumber, cscaTestTime.Add(time.Hour))
	if err := AuthorizeOCSPResponderWithCRL(cscaConfig(), responder, issuer, ref, revokedCRL); err == nil {
		t.Fatal("revoked delegated responder was accepted")
	}
}

func TestVerifyAndEvaluateOCSPResponseRequiresCRLForDelegatedResponder(t *testing.T) {
	issuerFixture := makeCscaTestCert(t, "ocsp-integrated-crl-issuer", nil, cscaCAOptions(1))
	delegatedFixture := makeDelegatedOCSPTestCert(t, issuerFixture, true, x509.KeyUsageDigitalSignature, false, false)
	issuerCerts, err := ParseCertificates(issuerFixture.der)
	if err != nil || len(issuerCerts) != 1 {
		t.Fatalf("parse issuer: %v", err)
	}
	responderCerts, err := ParseCertificates(delegatedFixture.der)
	if err != nil || len(responderCerts) != 1 {
		t.Fatalf("parse delegated responder: %v", err)
	}
	// The legacy combined entry point must fail closed for delegated responders;
	// callers must supply an issuer CRL through the strict entry point.
	basic := makeSignedTestBasicOCSP(t, delegatedFixture)
	status, err := VerifyAndEvaluateOCSPResponse(cscaConfig(), basic, &responderCerts[0], &issuerCerts[0], &responderCerts[0], cscaTestTime)
	if err == nil || status != OCSPStatusUnknown {
		t.Fatalf("delegated responder without CRL was not rejected: status=%q err=%v", status, err)
	}
}
