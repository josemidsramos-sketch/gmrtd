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
	keyHash, err := config.Hasher.CryptoHashByOid(id.HashAlgorithm.Algorithm, spki.SubjectPublicKey.Bytes)
	if err != nil {
		return false, fmt.Errorf("hash issuer public key: %w", err)
	}
	if !bytes.Equal(id.IssuerNameHash, nameHash) || !bytes.Equal(id.IssuerKeyHash, keyHash) {
		return false, nil
	}
	return true, nil
}
