package cms

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

func makeTestOCSPResponseDER(t *testing.T) []byte {
	t.Helper()
	responderID := asn1.RawValue{FullBytes: []byte{0xa2, 0x00}}
	goodStatus := asn1.RawValue{FullBytes: []byte{0x80, 0x00}}
	data := OCSPResponseData{
		ResponderID: responderID,
		ProducedAt: cscaTestTime,
		Responses: []OCSPSingleResponse{{
			CertID: OCSPCertID{
				HashAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}},
				IssuerNameHash: []byte{1},
				IssuerKeyHash: []byte{2},
				SerialNumber: big.NewInt(42),
			},
			CertStatus: goodStatus,
			ThisUpdate: cscaTestTime.Add(-time.Minute),
		}},
	}
	dataDER, err := asn1.Marshal(data)
	if err != nil { t.Fatal(err) }
	basicDER, err := asn1.Marshal(struct {
		TBSResponseData    asn1.RawValue
		SignatureAlgorithm AlgorithmIdentifier
		Signature          asn1.BitString
	}{
		TBSResponseData: asn1.RawValue{FullBytes: dataDER},
		SignatureAlgorithm: AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		Signature: asn1.BitString{Bytes: []byte{1}, BitLength: 8},
	})
	if err != nil { t.Fatal(err) }
	outerDER, err := asn1.Marshal(OCSPResponse{
		Status: 0,
		ResponseBytes: &OCSPResponseBytes{
			ResponseType: oidOCSPBasicResponse,
			Response: basicDER,
		},
	})
	if err != nil { t.Fatal(err) }
	return outerDER
}

func TestParseOCSPResponseBasic(t *testing.T) {
	outer, basic, err := ParseOCSPResponse(makeTestOCSPResponseDER(t))
	if err != nil { t.Fatalf("ParseOCSPResponse: %v", err) }
	if outer.Status != 0 || basic == nil || len(basic.TBSResponseData.Responses) != 1 {
		t.Fatal("parsed OCSP response does not contain expected BasicOCSPResponse")
	}
}

func TestParseOCSPResponseRejectsTrailingData(t *testing.T) {
	der := append(makeTestOCSPResponseDER(t), 0x00)
	if _, _, err := ParseOCSPResponse(der); err == nil {
		t.Fatal("expected trailing data rejection")
	}
}

func TestParseOCSPResponseRejectsUnsupportedResponseType(t *testing.T) {
	der, err := asn1.Marshal(OCSPResponse{
		Status: 0,
		ResponseBytes: &OCSPResponseBytes{
			ResponseType: asn1.ObjectIdentifier{1, 2, 3, 4},
			Response: []byte{0x30, 0x00},
		},
	})
	if err != nil { t.Fatal(err) }
	if _, _, err := ParseOCSPResponse(der); err == nil {
		t.Fatal("expected unsupported response type rejection")
	}
}

func TestParseOCSPResponseRejectsUnsuccessfulStatus(t *testing.T) {
	der, err := asn1.Marshal(OCSPResponse{Status: 2})
	if err != nil { t.Fatal(err) }
	if _, _, err := ParseOCSPResponse(der); err == nil {
		t.Fatal("expected unsuccessful status rejection")
	}
}

func TestMatchOCSPCertID(t *testing.T) {
	root := makeCscaTestCert(t, "ocsp-certid-root", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	leaf := makeCscaTestCert(t, "ocsp-certid-leaf", &root, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	target, err := ParseCertificates(leaf.der)
	if err != nil { t.Fatal(err) }
	alg := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	var spki struct {
		Algorithm AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(issuer.TbsCertificate.SubjectPublicKeyInfo.FullBytes, &spki); err != nil || len(rest) != 0 {
		t.Fatalf("parse issuer SPKI: %v", err)
	}
	nameHash, err := (DefaultCryptoHasher{}).CryptoHashByOid(alg, issuer.TbsCertificate.Subject.FullBytes)
	if err != nil { t.Fatal(err) }
	keyHash, err := (DefaultCryptoHasher{}).CryptoHashByOid(alg, spki.SubjectPublicKey.Bytes)
	if err != nil { t.Fatal(err) }
	id := OCSPCertID{HashAlgorithm: AlgorithmIdentifier{Algorithm: alg}, IssuerNameHash: nameHash, IssuerKeyHash: keyHash, SerialNumber: target[0].TbsCertificate.SerialNumber}
	ok, err := MatchOCSPCertID(cscaConfig(), id, &target[0], issuer)
	if err != nil || !ok { t.Fatalf("expected matching CertID, got ok=%v err=%v", ok, err) }
	id.HashAlgorithm.Parameters = asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagInteger,
		Bytes: []byte{1}, FullBytes: []byte{0x02, 0x01, 0x01},
	}
	if _, err := MatchOCSPCertID(cscaConfig(), id, &target[0], issuer); err == nil {
		t.Fatal("OCSP CertID hash algorithm with unsupported parameters was accepted")
	}
	id.HashAlgorithm.Parameters = asn1.RawValue{}
	id.IssuerKeyHash = bytes.Repeat([]byte{0}, len(keyHash))
	ok, err = MatchOCSPCertID(cscaConfig(), id, &target[0], issuer)
	if err != nil || ok { t.Fatalf("expected issuer key mismatch, got ok=%v err=%v", ok, err) }
}

func TestParseOCSPSingleResponseStatus(t *testing.T) {
	good := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}
	status, revokedAt, err := ParseOCSPSingleResponseStatus(good)
	if err != nil || status != OCSPStatusGood || revokedAt != nil {
		t.Fatalf("good status: status=%q revokedAt=%v err=%v", status, revokedAt, err)
	}
	unknown := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}
	status, revokedAt, err = ParseOCSPSingleResponseStatus(unknown)
	if err != nil || status != OCSPStatusUnknown || revokedAt != nil {
		t.Fatalf("unknown status: status=%q revokedAt=%v err=%v", status, revokedAt, err)
	}
	malformed := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{1}}
	if _, _, err := ParseOCSPSingleResponseStatus(malformed); err == nil {
		t.Fatal("expected malformed good status rejection")
	}
	unsupported := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3}
	if _, _, err := ParseOCSPSingleResponseStatus(unsupported); err == nil {
		t.Fatal("expected unsupported status rejection")
	}
}

func TestValidateOCSPFreshness(t *testing.T) {
	ref := cscaTestTime
	produced := ref.Add(-time.Minute)
	thisUpdate := ref.Add(-2 * time.Minute)
	nextUpdate := ref.Add(time.Minute)
	if err := ValidateOCSPFreshness(produced, thisUpdate, &nextUpdate, ref); err != nil {
		t.Fatalf("expected fresh response: %v", err)
	}
	// RFC 6960 permits pre-produced responses: producedAt may precede thisUpdate.
	preProduced := thisUpdate.Add(-time.Minute)
	if err := ValidateOCSPFreshness(preProduced, thisUpdate, &nextUpdate, ref); err != nil {
		t.Fatalf("expected valid pre-produced response: %v", err)
	}
	if err := ValidateOCSPFreshness(produced, thisUpdate, nil, ref); err == nil {
		t.Fatal("expected missing nextUpdate rejection")
	}
	expired := ref.Add(-time.Second)
	if err := ValidateOCSPFreshness(produced, thisUpdate, &expired, ref); err == nil {
		t.Fatal("expected expired response rejection")
	}
	// nextUpdate is the exclusive freshness boundary: at that exact instant,
	// the response is no longer current and must not be accepted.
	atBoundary := ref
	if err := ValidateOCSPFreshness(produced, thisUpdate, &atBoundary, ref); err == nil {
		t.Fatal("expected response to expire at the exact nextUpdate boundary")
	}
	futureProduced := ref.Add(time.Second)
	if err := ValidateOCSPFreshness(futureProduced, thisUpdate, &nextUpdate, ref); err == nil {
		t.Fatal("expected future producedAt rejection")
	}
}

func TestEvaluateOCSPCertStatusRejectsMissingReferenceAndDuplicate(t *testing.T) {
	root := makeCscaTestCert(t, "ocsp-evaluate-root", nil, cscaCAOptions(1))
	issuer := parsedTestIssuer(t, root)
	leaf := makeCscaTestCert(t, "ocsp-evaluate-leaf", &root, cscaTestOptions{
		isCA: false,
		keyUsage: x509.KeyUsageDigitalSignature,
	})
	target, err := ParseCertificates(leaf.der)
	if err != nil { t.Fatal(err) }

	var spki struct {
		Algorithm AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(issuer.TbsCertificate.SubjectPublicKeyInfo.FullBytes, &spki); err != nil || len(rest) != 0 {
		t.Fatalf("parse issuer SPKI: %v", err)
	}
	alg := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	nameHash, err := (DefaultCryptoHasher{}).CryptoHashByOid(alg, issuer.TbsCertificate.Subject.FullBytes)
	if err != nil { t.Fatal(err) }
	keyHash, err := (DefaultCryptoHasher{}).CryptoHashByOid(alg, spki.SubjectPublicKey.Bytes)
	if err != nil { t.Fatal(err) }

	next := cscaTestTime.Add(time.Hour)
	single := OCSPSingleResponse{
		CertID: OCSPCertID{
			HashAlgorithm: AlgorithmIdentifier{Algorithm: alg},
			IssuerNameHash: nameHash,
			IssuerKeyHash: keyHash,
			SerialNumber: target[0].TbsCertificate.SerialNumber,
		},
		CertStatus: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0},
		ThisUpdate: cscaTestTime.Add(-time.Minute),
		NextUpdate: &next,
	}
	basic := &BasicOCSPResponse{TBSResponseData: OCSPResponseData{
		ProducedAt: cscaTestTime,
		Responses: []OCSPSingleResponse{single},
	}}
	if _, err := EvaluateOCSPCertStatus(cscaConfig(), basic, &target[0], issuer, time.Time{}); err == nil {
		t.Fatal("expected missing reference time rejection")
	}
	status, err := EvaluateOCSPCertStatus(cscaConfig(), basic, &target[0], issuer, cscaTestTime)
	if err != nil || status != OCSPStatusGood {
		t.Fatalf("expected good status, got status=%q err=%v", status, err)
	}
	basic.TBSResponseData.Responses = append(basic.TBSResponseData.Responses, single)
	if _, err := EvaluateOCSPCertStatus(cscaConfig(), basic, &target[0], issuer, cscaTestTime); err == nil {
		t.Fatal("expected duplicate matching SingleResponse rejection")
	}
}

func TestParseOCSPRevokedInfoWithoutOptionalReason(t *testing.T) {
	revocationTime := cscaTestTime.Add(-2 * time.Hour)
	revokedDER, err := asn1.Marshal(struct {
		RevocationTime time.Time
	}{RevocationTime: revocationTime})
	if err != nil {
		t.Fatal(err)
	}
	var sequence asn1.RawValue
	if rest, err := asn1.Unmarshal(revokedDER, &sequence); err != nil || len(rest) != 0 {
		t.Fatalf("parse RevokedInfo fixture: %v", err)
	}
	parsed, err := ParseOCSPRevokedInfo(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: sequence.Bytes,
	})
	if err != nil {
		t.Fatalf("parse RevokedInfo without optional reason: %v", err)
	}
	if !parsed.RevocationTime.Equal(revocationTime) || parsed.Reason != nil {
		t.Fatalf("unexpected optional reason result: time=%v reason=%v", parsed.RevocationTime, parsed.Reason)
	}
}

func TestParseOCSPRevokedInfoRejectsMalformedChoice(t *testing.T) {
	tests := []asn1.RawValue{
		{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: false, Bytes: []byte{1}},
		{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: []byte{0x30, 0x00}},
		{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: []byte{0x30, 0x00}},
	}
	for i, status := range tests {
		if _, err := ParseOCSPRevokedInfo(status); err == nil {
			t.Errorf("malformed revoked status %d was accepted", i)
		}
	}
}

func TestParseOCSPRevokedInfoRejectsInvalidReason(t *testing.T) {
	for _, invalid := range []int{7, 11, -1} {
		reason := asn1.Enumerated(invalid)
		der, err := asn1.Marshal(struct {
			RevocationTime time.Time
			Reason *asn1.Enumerated `asn1:"explicit,optional,tag:0"`
		}{RevocationTime: cscaTestTime, Reason: &reason})
		if err != nil { t.Fatal(err) }
		var sequence asn1.RawValue
		if rest, err := asn1.Unmarshal(der, &sequence); err != nil || len(rest) != 0 {
			t.Fatalf("parse RevokedInfo fixture: %v", err)
		}
		status := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: sequence.Bytes}
		if _, err := ParseOCSPRevokedInfo(status); err == nil {
			t.Errorf("invalid CRLReason %d was accepted", invalid)
		}
	}
}

func TestParseOCSPRevokedInfoPreservesReason(t *testing.T) {
	revocationTime := cscaTestTime.Add(-time.Hour)
	reason := asn1.Enumerated(1) // keyCompromise
	revokedDER, err := asn1.Marshal(struct {
		RevocationTime time.Time
		Reason *asn1.Enumerated `asn1:"explicit,optional,tag:0"`
	}{RevocationTime: revocationTime, Reason: &reason})
	if err != nil {
		t.Fatal(err)
	}
	var sequence asn1.RawValue
	if rest, err := asn1.Unmarshal(revokedDER, &sequence); err != nil || len(rest) != 0 {
		t.Fatalf("parse RevokedInfo fixture: %v", err)
	}
	parsed, err := ParseOCSPRevokedInfo(asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: sequence.Bytes,
	})
	if err != nil {
		t.Fatalf("parse revoked info: %v", err)
	}
	if !parsed.RevocationTime.Equal(revocationTime) || parsed.Reason == nil || *parsed.Reason != reason {
		t.Fatalf("revocation details not preserved: time=%v reason=%v", parsed.RevocationTime, parsed.Reason)
	}
}

func TestParseOCSPSingleResponseRevokedStatus(t *testing.T) {
	revocationTime := cscaTestTime.Add(-time.Hour)
	revokedDER, err := asn1.Marshal(struct {
		RevocationTime time.Time
	}{RevocationTime: revocationTime})
	if err != nil {
		t.Fatal(err)
	}
	var sequence asn1.RawValue
	if rest, err := asn1.Unmarshal(revokedDER, &sequence); err != nil || len(rest) != 0 {
		t.Fatalf("parse RevokedInfo fixture: %v", err)
	}
	status, gotTime, err := ParseOCSPSingleResponseStatus(asn1.RawValue{
		Class: asn1.ClassContextSpecific,
		Tag: 1,
		IsCompound: true,
		Bytes: sequence.Bytes,
	})
	if err != nil {
		t.Fatalf("parse revoked status: %v", err)
	}
	if status != OCSPStatusRevoked || gotTime == nil || !gotTime.Equal(revocationTime) {
		t.Fatalf("unexpected revoked result: status=%q time=%v", status, gotTime)
	}
}

func TestValidateOCSPExtensions(t *testing.T) {
	critical := Extensions{{ObjectId: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true}}
	if err := validateOCSPExtensions(critical, "test"); err == nil {
		t.Fatal("expected unsupported critical extension rejection")
	}
	duplicate := Extensions{{ObjectId: asn1.ObjectIdentifier{1, 2, 3, 4}}, {ObjectId: asn1.ObjectIdentifier{1, 2, 3, 4}}}
	if err := validateOCSPExtensions(duplicate, "test"); err == nil {
		t.Fatal("expected duplicate extension rejection")
	}
	nonCritical := Extensions{{ObjectId: asn1.ObjectIdentifier{1, 2, 3, 5}}}
	if err := validateOCSPExtensions(nonCritical, "test"); err != nil {
		t.Fatalf("non-critical extension should remain acceptable: %v", err)
	}
}
