package cms

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/asn1"
	"math/big"
	"testing"
)

func makeSignedTestBasicOCSP(t *testing.T, responder cscaTestCert) *BasicOCSPResponse {
	t.Helper()
	name := responder.cert.RawSubject
	responderID := asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 1,
		IsCompound: true,
		Bytes: name,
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
