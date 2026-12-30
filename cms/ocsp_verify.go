package cms

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/gmrtd/gmrtd/oid"
)

// VerifyOCSPResponseSignature verifies the signature over the exact DER-encoded
// ResponseData and checks that responderID identifies responder. The responder
// certificate must be supplied by the caller; embedded certificates are not trusted
// or selected automatically.
func VerifyOCSPResponseSignature(config *CMSConfig, basic *BasicOCSPResponse, responder *Certificate) error {
	if config == nil || config.Hasher == nil || config.Parser == nil || basic == nil || responder == nil {
		return fmt.Errorf("CMS config with hasher and ASN.1 parser, BasicOCSPResponse and responder certificate are required")
	}
	if len(basic.TBSResponseData.Raw) == 0 || basic.Signature.BitLength == 0 {
		return fmt.Errorf("OCSP signed response data and signature are required")
	}
	if basic.Signature.BitLength != len(basic.Signature.Bytes)*8 {
		return fmt.Errorf("OCSP signature contains unused bits")
	}

	matches, err := MatchOCSPResponderID(config, basic.TBSResponseData.ResponderID, responder)
	if err != nil {
		return fmt.Errorf("match OCSP ResponderID: %w", err)
	}
	if !matches {
		return fmt.Errorf("OCSP ResponderID does not identify supplied responder certificate")
	}

	verifier, err := basic.SignatureAlgorithm.signatureVerifier(config, nil)
	if err != nil {
		return fmt.Errorf("resolve OCSP signature algorithm: %w", err)
	}
	digest, err := config.Hasher.CryptoHashByOid(verifier.digestAlg, basic.TBSResponseData.Raw)
	if err != nil {
		return fmt.Errorf("hash OCSP ResponseData: %w", err)
	}
	if err := verifier.verify(responder.TbsCertificate.SubjectPublicKeyInfo.FullBytes, digest, basic.Signature.Bytes); err != nil {
		return fmt.Errorf("verify BasicOCSPResponse signature: %w", err)
	}
	return nil
}

// MatchOCSPResponderID checks RFC 6960 ResponderID byName or byKey against a
// supplied certificate. byKey is SHA-1 over the subjectPublicKey BIT STRING
// contents, independently of the CertID hash algorithm.
func MatchOCSPResponderID(config *CMSConfig, responderID asn1.RawValue, responder *Certificate) (bool, error) {
	if config == nil || config.Hasher == nil || responder == nil {
		return false, fmt.Errorf("CMS config and responder certificate are required")
	}
	if responderID.Class != asn1.ClassContextSpecific {
		return false, fmt.Errorf("invalid OCSP ResponderID class")
	}
	switch responderID.Tag {
	case 1: // byName [1] Name
		if !responderID.IsCompound {
			return false, fmt.Errorf("OCSP responder byName must be constructed")
		}
		// byName is [1] Name with IMPLICIT tagging. RawValue.Bytes contains
		// the contents of the Name SEQUENCE, without its universal SEQUENCE tag.
		// ParseRDNSequence expects a complete DER-encoded Name, so restore it.
		nameDER, err := asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
			IsCompound: true, Bytes: responderID.Bytes,
		})
		if err != nil {
			return false, fmt.Errorf("encode OCSP responder name: %w", err)
		}
		name, err := ParseRDNSequence(nameDER)
		if err != nil {
			return false, fmt.Errorf("parse OCSP responder name: %w", err)
		}
		certName, err := ParseRDNSequence(responder.TbsCertificate.Subject.FullBytes)
		if err != nil {
			return false, fmt.Errorf("parse responder certificate subject: %w", err)
		}
		return name.Equal(*certName), nil
	case 2: // byKey [2] KeyHash; the OCTET STRING tag is implicit.
		// RawValue.Bytes therefore contains the hash octets directly, not a
		// nested universal OCTET STRING encoding.
		if responderID.IsCompound {
			return false, fmt.Errorf("OCSP responder byKey must be primitive")
		}
		keyHash := responderID.Bytes
		if len(keyHash) != 20 {
			return false, fmt.Errorf("OCSP responder key hash must be 20-byte SHA-1")
		}
		var spki SubjectPublicKeyInfo
		rest, err := asn1.Unmarshal(responder.TbsCertificate.SubjectPublicKeyInfo.FullBytes, &spki)
		if err != nil || len(rest) != 0 {
			return false, fmt.Errorf("parse responder SubjectPublicKeyInfo")
		}
		if spki.SubjectPublicKey.BitLength != len(spki.SubjectPublicKey.Bytes)*8 {
			return false, fmt.Errorf("responder subjectPublicKey is not octet-aligned")
		}
		expected, err := config.Hasher.CryptoHashByOid(oid.OidHashAlgorithmSHA1, spki.SubjectPublicKey.Bytes)
		if err != nil {
			return false, fmt.Errorf("hash responder public key: %w", err)
		}
		return bytes.Equal(keyHash, expected), nil
	default:
		return false, fmt.Errorf("unsupported OCSP ResponderID tag %d", responderID.Tag)
	}
}

// AuthorizeOCSPResponder verifies that responder is either the issuer itself or
// a directly delegated OCSP responder certificate issued by issuer. The issuer
// must already have been authenticated by the caller; this function does not
// establish trust in issuer or promote embedded certificates to trust anchors.
func AuthorizeOCSPResponder(config *CMSConfig, responder, issuer *Certificate, referenceTime time.Time) error {
	if config == nil || config.Hasher == nil || config.Parser == nil || responder == nil || issuer == nil {
		return fmt.Errorf("CMS config, responder and independently trusted issuer are required")
	}
	if referenceTime.IsZero() {
		return fmt.Errorf("explicit OCSP reference time is required")
	}
	if len(responder.Raw) == 0 || len(issuer.Raw) == 0 {
		return fmt.Errorf("responder and trusted issuer must retain their original DER certificates")
	}
	local := *config
	local.ReferenceTime = &referenceTime

	if bytes.Equal(responder.Raw, issuer.Raw) {
		if err := checkValidityPeriod(responder.TbsCertificate.Validity, local.ReferenceTime); err != nil {
			return fmt.Errorf("OCSP issuer responder validity: %w", err)
		}
		if unrecognized := responder.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
			return fmt.Errorf("OCSP issuer responder has unrecognized critical extension %s", unrecognized[0].ObjectId)
		}
		return nil
	}

	if err := checkValidityPeriod(responder.TbsCertificate.Validity, local.ReferenceTime); err != nil {
		return fmt.Errorf("delegated OCSP responder validity: %w", err)
	}
	if unrecognized := responder.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
		return fmt.Errorf("delegated OCSP responder has unrecognized critical extension %s", unrecognized[0].ObjectId)
	}
	ku, err := responder.TbsCertificate.Extensions.KeyUsage()
	if err != nil {
		return fmt.Errorf("parse delegated responder keyUsage: %w", err)
	}
	if ku == nil || !ku.HasBit(KeyUsageDigitalSignature) {
		return fmt.Errorf("delegated OCSP responder must assert digitalSignature key usage")
	}
	eku, err := responder.TbsCertificate.Extensions.ExtKeyUsage()
	if err != nil {
		return fmt.Errorf("parse delegated responder extendedKeyUsage: %w", err)
	}
	if !eku.HasOID(oidOCSPSigning) {
		return fmt.Errorf("delegated OCSP responder must assert id-kp-OCSPSigning")
	}

	// Require a direct issuer/subject DN match before invoking Gmrtd's certificate
	// signature/path verifier with only the caller-supplied issuer as trust input.
	responderIssuer, err := ParseRDNSequence(responder.TbsCertificate.Issuer.FullBytes)
	if err != nil {
		return fmt.Errorf("parse delegated responder issuer DN: %w", err)
	}
	issuerSubject, err := ParseRDNSequence(issuer.TbsCertificate.Subject.FullBytes)
	if err != nil {
		return fmt.Errorf("parse OCSP issuer subject DN: %w", err)
	}
	if !responderIssuer.Equal(*issuerSubject) {
		return fmt.Errorf("delegated OCSP responder is not directly issued by supplied issuer")
	}
	pool := &GenericCertPool{}
	if err := pool.Add([]byte(issuer.Raw)); err != nil {
		return fmt.Errorf("add supplied OCSP issuer: %w", err)
	}
	if _, err := responder.VerifyWithConfig(&local, pool); err != nil {
		return fmt.Errorf("verify delegated OCSP responder certificate: %w", err)
	}
	return nil
}

// VerifyAndEvaluateOCSPResponse authenticates the responder certificate and
// BasicOCSPResponse signature before evaluating the target certificate status.
// The issuer must come from an independently established trusted chain.
func VerifyAndEvaluateOCSPResponse(config *CMSConfig, basic *BasicOCSPResponse, certificate, issuer, responder *Certificate, referenceTime time.Time) (OCSPStatus, error) {
	if basic == nil || len(basic.TBSResponseData.Raw) == 0 {
		return OCSPStatusUnknown, fmt.Errorf("OCSP signed ResponseData DER is required")
	}

	// Re-decode the exact bytes covered by the signature. BasicOCSPResponse is
	// an exported, mutable Go value; evaluating its already-decoded fields
	// would allow those fields to diverge from the signed DER after parsing.
	var signedData OCSPResponseData
	rest, err := asn1.Unmarshal(basic.TBSResponseData.Raw, &signedData)
	if err != nil {
		return OCSPStatusUnknown, fmt.Errorf("re-parse signed OCSP ResponseData: %w", err)
	}
	if len(rest) != 0 || len(signedData.Raw) == 0 {
		return OCSPStatusUnknown, fmt.Errorf("signed OCSP ResponseData contains trailing data or is empty")
	}
	authenticated := *basic
	authenticated.TBSResponseData = signedData

	if err := AuthorizeOCSPResponder(config, responder, issuer, referenceTime); err != nil {
		return OCSPStatusUnknown, err
	}
	if !bytes.Equal(responder.Raw, issuer.Raw) {
		return OCSPStatusUnknown, fmt.Errorf("delegated OCSP responder requires VerifyAndEvaluateOCSPResponseWithCRL")
	}
	if err := VerifyOCSPResponseSignature(config, &authenticated, responder); err != nil {
		return OCSPStatusUnknown, err
	}
	status, err := EvaluateOCSPCertStatus(config, &authenticated, certificate, issuer, referenceTime)
	if err != nil {
		return OCSPStatusUnknown, err
	}
	return status, nil
}
