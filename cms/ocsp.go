package cms

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"
)

// OCSPStatus is the result of an authenticated OCSP status check.
type OCSPStatus string

const (
	OCSPStatusGood    OCSPStatus = "good"
	OCSPStatusRevoked OCSPStatus = "revoked"
	OCSPStatusUnknown OCSPStatus = "unknown"
)

const maxOCSPResponseSize = 1 << 20 // 1 MiB; caller may impose a lower transport limit.

var (
	oidOCSPBasicResponse = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPSigning       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 9}
)

// OCSPResponse is the RFC 6960 outer response. ResponseBytes is present only
// for successful responses.
type OCSPResponse struct {
	Raw           asn1.RawContent
	Status        asn1.Enumerated
	ResponseBytes *OCSPResponseBytes `asn1:"explicit,optional,tag:0"`
}

type OCSPResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

// BasicOCSPResponse retains the exact signed ResponseData DER.
type BasicOCSPResponse struct {
	Raw                asn1.RawContent
	TBSResponseData    OCSPResponseData
	SignatureAlgorithm AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

type OCSPResponseData struct {
	Raw                asn1.RawContent
	Version            int `asn1:"explicit,optional,default:0,tag:0"`
	ResponderID        asn1.RawValue
	ProducedAt         time.Time
	Responses          []OCSPSingleResponse
	ResponseExtensions Extensions `asn1:"explicit,optional,tag:1"`
}

type OCSPSingleResponse struct {
	Raw          asn1.RawContent
	CertID       OCSPCertID
	CertStatus   asn1.RawValue
	ThisUpdate   time.Time
	NextUpdate   *time.Time  `asn1:"explicit,optional,tag:0"`
	Extensions   Extensions `asn1:"explicit,optional,tag:1"`
}

type OCSPCertID struct {
	HashAlgorithm AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

// ParseOCSPResponse strictly parses the outer OCSPResponse and its
// BasicOCSPResponse payload. It does not authenticate the response.
func ParseOCSPResponse(der []byte) (*OCSPResponse, *BasicOCSPResponse, error) {
	if len(der) == 0 {
		return nil, nil, fmt.Errorf("OCSP response DER is empty")
	}
	if len(der) > maxOCSPResponseSize {
		return nil, nil, fmt.Errorf("OCSP response exceeds maximum size of %d bytes", maxOCSPResponseSize)
	}
	var response OCSPResponse
	rest, err := asn1.Unmarshal(der, &response)
	if err != nil {
		return nil, nil, fmt.Errorf("parse OCSPResponse: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("OCSPResponse contains trailing data")
	}
	if response.Status != 0 {
		return &response, nil, fmt.Errorf("OCSP responder returned unsuccessful status %d", response.Status)
	}
	if response.ResponseBytes == nil {
		return &response, nil, fmt.Errorf("successful OCSPResponse has no responseBytes")
	}
	if !response.ResponseBytes.ResponseType.Equal(oidOCSPBasicResponse) {
		return &response, nil, fmt.Errorf("unsupported OCSP response type %s", response.ResponseBytes.ResponseType)
	}
	var basic BasicOCSPResponse
	rest, err = asn1.Unmarshal(response.ResponseBytes.Response, &basic)
	if err != nil {
		return &response, nil, fmt.Errorf("parse BasicOCSPResponse: %w", err)
	}
	if len(rest) != 0 {
		return &response, nil, fmt.Errorf("BasicOCSPResponse contains trailing data")
	}
	if len(basic.TBSResponseData.Raw) == 0 || basic.Signature.BitLength == 0 {
		return &response, nil, fmt.Errorf("BasicOCSPResponse is missing signed data or signature")
	}
	rid := basic.TBSResponseData.ResponderID
	if rid.Class != asn1.ClassContextSpecific || (rid.Tag != 1 && rid.Tag != 2) || len(rid.FullBytes) == 0 {
		return &response, nil, fmt.Errorf("BasicOCSPResponse has invalid ResponderID")
	}
	if basic.TBSResponseData.Version != 0 {
		return &response, nil, fmt.Errorf("unsupported OCSP response version %d", basic.TBSResponseData.Version)
	}
	if len(basic.TBSResponseData.Responses) == 0 {
		return &response, nil, fmt.Errorf("BasicOCSPResponse contains no SingleResponse entries")
	}
	return &response, &basic, nil
}

// MatchOCSPCertID compares an OCSP CertID with a target certificate and its
// issuer using the configured Gmrtd hasher. It only establishes identifier
// correspondence; it does not authenticate the OCSP response or responder.
func MatchOCSPCertID(config *CMSConfig, id OCSPCertID, certificate, issuer *Certificate) (bool, error) {
	if config == nil || config.Hasher == nil {
		return false, fmt.Errorf("CMS config with hasher is required")
	}
	if certificate == nil || issuer == nil || certificate.TbsCertificate.SerialNumber == nil {
		return false, fmt.Errorf("target and issuer certificates are required")
	}
	if id.SerialNumber == nil || id.SerialNumber.Sign() <= 0 {
		return false, fmt.Errorf("OCSP CertID has invalid serial number")
	}
	if id.SerialNumber.Cmp(certificate.TbsCertificate.SerialNumber) != 0 {
		return false, nil
	}
	if len(id.HashAlgorithm.Algorithm) == 0 {
		return false, fmt.Errorf("OCSP CertID hash algorithm is missing")
	}
	if !nullOrAbsent(id.HashAlgorithm.Parameters) {
		return false, fmt.Errorf("OCSP CertID hash algorithm has unsupported parameters")
	}
	nameHash, err := config.Hasher.CryptoHashByOid(id.HashAlgorithm.Algorithm, issuer.TbsCertificate.Subject.FullBytes)
	if err != nil {
		return false, fmt.Errorf("hash issuer subject name: %w", err)
	}
	var spki struct {
		Algorithm        AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	rest, err := asn1.Unmarshal(issuer.TbsCertificate.SubjectPublicKeyInfo.FullBytes, &spki)
	if err != nil || len(rest) != 0 {
		return false, fmt.Errorf("parse issuer SubjectPublicKeyInfo")
	}
	if spki.SubjectPublicKey.BitLength != len(spki.SubjectPublicKey.Bytes)*8 {
		return false, fmt.Errorf("issuer subjectPublicKey is not octet-aligned")
	}
	keyHash, err := config.Hasher.CryptoHashByOid(id.HashAlgorithm.Algorithm, spki.SubjectPublicKey.Bytes)
	if err != nil {
		return false, fmt.Errorf("hash issuer public key: %w", err)
	}
	if !bytes.Equal(id.IssuerNameHash, nameHash) || !bytes.Equal(id.IssuerKeyHash, keyHash) {
		return false, nil
	}
	return true, nil
}

// OCSPRevokedInfo preserves the revocation time and optional RFC 6960 reason.
type OCSPRevokedInfo struct {
	RevocationTime time.Time
	Reason         *asn1.Enumerated `asn1:"explicit,optional,tag:0"`
}

// ParseOCSPRevokedInfo decodes the revoked [1] IMPLICIT RevokedInfo choice.
// The returned reason is nil when the optional reason field is absent.
func ParseOCSPRevokedInfo(status asn1.RawValue) (*OCSPRevokedInfo, error) {
	if status.Class != asn1.ClassContextSpecific || status.Tag != 1 || !status.IsCompound || len(status.Bytes) == 0 {
		return nil, fmt.Errorf("malformed OCSP revoked status")
	}
	sequenceDER, err := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSequence,
		IsCompound: true, Bytes: status.Bytes,
	})
	if err != nil {
		return nil, fmt.Errorf("encode OCSP RevokedInfo: %w", err)
	}
	var revoked OCSPRevokedInfo
	rest, err := asn1.Unmarshal(sequenceDER, &revoked)
	if err != nil || len(rest) != 0 || revoked.RevocationTime.IsZero() {
		return nil, fmt.Errorf("decode OCSP RevokedInfo")
	}
	if revoked.Reason != nil {
		reason := int(*revoked.Reason)
		if reason < 0 || reason > 10 || reason == 7 {
			return nil, fmt.Errorf("OCSP RevokedInfo contains invalid CRLReason %d", reason)
		}
	}
	revoked.RevocationTime = revoked.RevocationTime.UTC()
	return &revoked, nil
}

// ParseOCSPSingleResponseStatus decodes the context-specific CertStatus choice.
// It preserves backward compatibility; use ParseOCSPRevokedInfo when the reason
// code is also needed for audit or reporting.
func ParseOCSPSingleResponseStatus(status asn1.RawValue) (OCSPStatus, *time.Time, error) {
	if status.Class != asn1.ClassContextSpecific {
		return OCSPStatusUnknown, nil, fmt.Errorf("OCSP CertStatus is not context-specific")
	}
	switch status.Tag {
	case 0: // good [0] IMPLICIT NULL
		if status.IsCompound || len(status.Bytes) != 0 {
			return OCSPStatusUnknown, nil, fmt.Errorf("malformed OCSP good status")
		}
		return OCSPStatusGood, nil, nil
	case 2: // unknown [2] IMPLICIT NULL
		if status.IsCompound || len(status.Bytes) != 0 {
			return OCSPStatusUnknown, nil, fmt.Errorf("malformed OCSP unknown status")
		}
		return OCSPStatusUnknown, nil, nil
	case 1:
		revoked, err := ParseOCSPRevokedInfo(status)
		if err != nil {
			return OCSPStatusUnknown, nil, err
		}
		t := revoked.RevocationTime
		return OCSPStatusRevoked, &t, nil
	default:
		return OCSPStatusUnknown, nil, fmt.Errorf("unsupported OCSP CertStatus tag %d", status.Tag)
	}
}

// ValidateOCSPFreshness applies a conservative time policy to one SingleResponse.
// nextUpdate is required; responses without it remain unknown. The explicit
// reference time is used instead of the machine clock.
func ValidateOCSPFreshness(producedAt, thisUpdate time.Time, nextUpdate *time.Time, referenceTime time.Time) error {
	if producedAt.IsZero() || thisUpdate.IsZero() || referenceTime.IsZero() {
		return fmt.Errorf("OCSP producedAt, thisUpdate and reference time are required")
	}
	if nextUpdate == nil || nextUpdate.IsZero() {
		return fmt.Errorf("OCSP nextUpdate is required by the conservative freshness policy")
	}
	ref := referenceTime.UTC()
	if producedAt.After(ref) {
		return fmt.Errorf("OCSP response was produced after reference time")
	}
	if thisUpdate.After(ref) {
		return fmt.Errorf("OCSP SingleResponse is not yet valid")
	}
	if !thisUpdate.Before(nextUpdate.UTC()) {
		return fmt.Errorf("OCSP thisUpdate must be before nextUpdate")
	}
	if !ref.Before(nextUpdate.UTC()) {
		return fmt.Errorf("OCSP SingleResponse has expired")
	}
	if producedAt.Before(thisUpdate) {
		return fmt.Errorf("OCSP producedAt precedes thisUpdate")
	}
	return nil
}

// EvaluateOCSPCertStatus selects exactly one SingleResponse for the target
// certificate and evaluates its status at referenceTime. This function does
// NOT authenticate the BasicOCSPResponse signature or responder; callers must
// not treat its result as trusted revocation evidence until those checks exist.
// validateOCSPExtensions rejects critical extensions until an explicit RFC 6960
// extension policy is implemented. Duplicate extension OIDs are rejected to
// avoid ambiguous interpretation. Non-critical extensions are retained but ignored.
func validateOCSPExtensions(extensions Extensions, scope string) error {
	seen := make(map[string]struct{}, len(extensions))
	for i, extension := range extensions {
		oid := extension.ObjectId.String()
		if oid == "" {
			return fmt.Errorf("%s extension %d has an empty OID", scope, i)
		}
		if _, exists := seen[oid]; exists {
			return fmt.Errorf("%s contains duplicate extension %s", scope, oid)
		}
		seen[oid] = struct{}{}
		if bool(extension.Critical) {
			return fmt.Errorf("%s contains unsupported critical extension %s", scope, oid)
		}
	}
	return nil
}
func EvaluateOCSPCertStatus(config *CMSConfig, basic *BasicOCSPResponse, certificate, issuer *Certificate, referenceTime time.Time) (OCSPStatus, error) {
	if config == nil || config.Hasher == nil || basic == nil || certificate == nil || issuer == nil {
		return OCSPStatusUnknown, fmt.Errorf("OCSP response, CMS config, target and issuer are required")
	}
	if referenceTime.IsZero() {
		return OCSPStatusUnknown, fmt.Errorf("OCSP reference time is required")
	}
	if err := validateOCSPExtensions(basic.TBSResponseData.ResponseExtensions, "OCSP ResponseData"); err != nil {
		return OCSPStatusUnknown, err
	}
	var matched *OCSPSingleResponse
	for i := range basic.TBSResponseData.Responses {
		single := &basic.TBSResponseData.Responses[i]
		ok, err := MatchOCSPCertID(config, single.CertID, certificate, issuer)
		if err != nil {
			return OCSPStatusUnknown, fmt.Errorf("match OCSP CertID at index %d: %w", i, err)
		}
		if !ok {
			continue
		}
		if matched != nil {
			return OCSPStatusUnknown, fmt.Errorf("OCSP response contains duplicate matching SingleResponse entries")
		}
		matched = single
	}
	if matched == nil {
		return OCSPStatusUnknown, fmt.Errorf("OCSP response has no matching SingleResponse")
	}
	if err := validateOCSPExtensions(matched.Extensions, "OCSP SingleResponse"); err != nil {
		return OCSPStatusUnknown, err
	}
	if err := ValidateOCSPFreshness(basic.TBSResponseData.ProducedAt, matched.ThisUpdate, matched.NextUpdate, referenceTime); err != nil {
		return OCSPStatusUnknown, err
	}
	status, revokedAt, err := ParseOCSPSingleResponseStatus(matched.CertStatus)
	if err != nil {
		return OCSPStatusUnknown, err
	}
	if status == OCSPStatusRevoked {
		if revokedAt == nil {
			return OCSPStatusUnknown, fmt.Errorf("revoked OCSP status has no revocation time")
		}
		// A revocation with a future revocationTime does not revoke the
		// certificate at this historical reference time.
		if revokedAt.After(referenceTime) {
			return OCSPStatusGood, nil
		}
	}
	return status, nil
}

