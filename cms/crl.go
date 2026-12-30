package cms

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/gmrtd/gmrtd/oid"
)

type CRLStatus string

const (
	CRLStatusGood CRLStatus = "good"
	CRLStatusRevoked CRLStatus = "revoked"
	CRLStatusUnknown CRLStatus = "unknown"
)

var (
	oidCRLNumber = asn1.ObjectIdentifier{2, 5, 29, 20}
	oidDeltaCRL = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
)

type CertificateRevocationList struct {
	Raw asn1.RawContent
	TBSCertList TBSCertList
	SignatureAlgorithm AlgorithmIdentifier
	SignatureValue asn1.BitString
}

type TBSCertList struct {
	Raw asn1.RawContent
	Version int `asn1:"optional,default:0"`
	Signature AlgorithmIdentifier
	Issuer asn1.RawValue
	ThisUpdate time.Time
	NextUpdate *time.Time `asn1:"optional"`
	RevokedCertificates []RevokedCertificate `asn1:"optional"`
	Extensions Extensions `asn1:"explicit,optional,tag:0"`
}

type RevokedCertificate struct {
	SerialNumber *big.Int
	RevocationTime time.Time
	Extensions Extensions `asn1:"optional"`
}

func ParseCertificateRevocationList(der []byte) (*CertificateRevocationList, error) {
	if len(der) == 0 { return nil, fmt.Errorf("CRL DER is empty") }
	var crl CertificateRevocationList
	rest, err := asn1.Unmarshal(der, &crl)
	if err != nil { return nil, fmt.Errorf("parse CRL DER: %w", err) }
	if len(rest) != 0 { return nil, fmt.Errorf("CRL DER contains trailing data") }
	if len(crl.TBSCertList.Raw) == 0 || crl.SignatureValue.BitLength == 0 {
		return nil, fmt.Errorf("CRL is missing signed content or signature")
	}
	if crl.SignatureValue.BitLength != len(crl.SignatureValue.Bytes)*8 {
		return nil, fmt.Errorf("CRL signature contains unused bits")
	}
	return &crl, nil
}

// VerifyCertificateRevocation requires an independently trusted issuer and an explicit
// reference time. Unsupported CRL scope mechanisms are rejected, not treated as good.
func VerifyCertificateRevocation(config *CMSConfig, crlDER []byte, issuer *Certificate, serial *big.Int) (CRLStatus, error) {
	if config == nil || config.Hasher == nil || config.Parser == nil || config.ReferenceTime == nil || config.ReferenceTime.IsZero() {
		return CRLStatusUnknown, fmt.Errorf("CMS config with parser, hasher and explicit reference time is required")
	}
	if issuer == nil || len(issuer.Raw) == 0 || serial == nil || serial.Sign() <= 0 {
		return CRLStatusUnknown, fmt.Errorf("valid issuer certificate and serial number are required")
	}
	crl, err := ParseCertificateRevocationList(crlDER)
	if err != nil { return CRLStatusUnknown, err }
	if !algorithmIdentifiersEqual(crl.TBSCertList.Signature, crl.SignatureAlgorithm) {
		return CRLStatusUnknown, fmt.Errorf("CRL signature algorithms do not match")
	}
	crlName, err := ParseRDNSequence(crl.TBSCertList.Issuer.FullBytes)
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse CRL issuer: %w", err) }
	issuerName, err := ParseRDNSequence(issuer.TbsCertificate.Subject.FullBytes)
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse issuer subject: %w", err) }
	if !crlName.Equal(*issuerName) { return CRLStatusUnknown, fmt.Errorf("CRL issuer does not match issuer certificate") }
	issuerRef := config.ReferenceTime.UTC()
	issuerNotBefore, issuerNotAfter, err := issuer.TbsCertificate.Validity.Parse()
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse issuer certificate validity: %w", err) }
	if issuerRef.Before(issuerNotBefore) || issuerRef.After(issuerNotAfter) {
		return CRLStatusUnknown, fmt.Errorf("issuer certificate is not valid at reference time")
	}
	basicConstraints, err := issuer.TbsCertificate.Extensions.BasicConstraints()
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse issuer basicConstraints: %w", err) }
	if basicConstraints == nil || !basicConstraints.IsCA {
		return CRLStatusUnknown, fmt.Errorf("CRL issuer certificate is not a CA")
	}
	ku, err := issuer.TbsCertificate.Extensions.KeyUsage()
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse issuer keyUsage: %w", err) }
	if ku == nil || !ku.HasBit(KeyUsageCRLSign) { return CRLStatusUnknown, fmt.Errorf("issuer certificate lacks cRLSign") }
	if crl.TBSCertList.Version < 0 || crl.TBSCertList.Version > 1 {
		return CRLStatusUnknown, fmt.Errorf("unsupported CRL version: %d", crl.TBSCertList.Version)
	}
	if len(crl.TBSCertList.Extensions) > 0 && crl.TBSCertList.Version != 1 {
		return CRLStatusUnknown, fmt.Errorf("CRL extensions require v2 CRL")
	}
	if crl.TBSCertList.NextUpdate == nil { return CRLStatusUnknown, fmt.Errorf("CRL nextUpdate is required") }
	if !crl.TBSCertList.ThisUpdate.Before(*crl.TBSCertList.NextUpdate) {
		return CRLStatusUnknown, fmt.Errorf("CRL thisUpdate must be before nextUpdate")
	}
	ref := config.ReferenceTime.UTC()
	if ref.Before(crl.TBSCertList.ThisUpdate) { return CRLStatusUnknown, fmt.Errorf("CRL is not yet valid") }
	// nextUpdate is the exclusive end of the CRL validity interval.
	if !ref.Before(*crl.TBSCertList.NextUpdate) { return CRLStatusUnknown, fmt.Errorf("CRL has expired") }
	if err := validateUniqueExtensions(crl.TBSCertList.Extensions, "CRL"); err != nil { return CRLStatusUnknown, err }
	if err := validateCRLExtensions(crl.TBSCertList.Extensions); err != nil { return CRLStatusUnknown, err }
	aki, err := crl.TBSCertList.Extensions.AuthorityKeyIdentifier()
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse CRL AKI: %w", err) }
	if aki == nil || len(aki.KeyIdentifier) == 0 { return CRLStatusUnknown, fmt.Errorf("CRL AKI keyIdentifier is required") }
	if len(aki.AuthorityCertIssuer) != 0 || len(aki.AuthorityCertSerialNumber) != 0 {
		return CRLStatusUnknown, fmt.Errorf("CRL AKI authorityCertIssuer/serial is unsupported")
	}
	ski, err := issuer.TbsCertificate.Extensions.SubjectKeyIdentifier()
	if err != nil { return CRLStatusUnknown, fmt.Errorf("parse issuer SKI: %w", err) }
	if ski == nil || !bytes.Equal(aki.KeyIdentifier, *ski) { return CRLStatusUnknown, fmt.Errorf("CRL AKI does not match issuer SKI") }
	seenSerials := make(map[string]struct{}, len(crl.TBSCertList.RevokedCertificates))
	for i, entry := range crl.TBSCertList.RevokedCertificates {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() <= 0 { return CRLStatusUnknown, fmt.Errorf("CRL entry %d has invalid serial", i) }
		serialKey := entry.SerialNumber.String()
		if _, exists := seenSerials[serialKey]; exists {
			return CRLStatusUnknown, fmt.Errorf("CRL contains duplicate revoked serial: %s", serialKey)
		}
		seenSerials[serialKey] = struct{}{}
		if entry.RevocationTime.After(ref) {
			return CRLStatusUnknown, fmt.Errorf("CRL entry %d has a future revocation time", i)
		}
		if len(entry.Extensions) > 0 && crl.TBSCertList.Version != 1 {
			return CRLStatusUnknown, fmt.Errorf("CRL entry %d extensions require v2 CRL", i)
		}
		if err := validateUniqueExtensions(entry.Extensions, fmt.Sprintf("CRL entry %d", i)); err != nil { return CRLStatusUnknown, err }
		for _, ext := range entry.Extensions {
			if ext.ObjectId.Equal(oidCertificateIssuer) { return CRLStatusUnknown, fmt.Errorf("indirect CRL entries are unsupported") }
			if bool(ext.Critical) { return CRLStatusUnknown, fmt.Errorf("unknown critical CRL entry extension: %s", ext.ObjectId) }
		}
	}
	verifier, err := crl.SignatureAlgorithm.signatureVerifier(config, nil)
	if err != nil { return CRLStatusUnknown, fmt.Errorf("resolve CRL signature algorithm: %w", err) }
	digest, err := config.Hasher.CryptoHashByOid(verifier.digestAlg, crl.TBSCertList.Raw)
	if err != nil { return CRLStatusUnknown, fmt.Errorf("hash CRL TBS: %w", err) }
	if err := verifier.verify(issuer.TbsCertificate.SubjectPublicKeyInfo.FullBytes, digest, crl.SignatureValue.Bytes); err != nil {
		return CRLStatusUnknown, fmt.Errorf("CRL signature verification failed: %w", err)
	}
	for _, entry := range crl.TBSCertList.RevokedCertificates {
		if entry.SerialNumber.Cmp(serial) == 0 { return CRLStatusRevoked, nil }
	}
	return CRLStatusGood, nil
}

func validateUniqueExtensions(exts Extensions, scope string) error {
	seen := make(map[string]struct{}, len(exts))
	for _, ext := range exts {
		key := ext.ObjectId.String()
		if _, exists := seen[key]; exists {
			return fmt.Errorf("duplicate %s extension: %s", scope, key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateCRLExtensions(exts Extensions) error {
	for _, ext := range exts {
		switch {
		case ext.ObjectId.Equal(oid.OidAuthorityKeyIdentifier), ext.ObjectId.Equal(oidCRLNumber):
		case ext.ObjectId.Equal(oidDeltaCRL): return fmt.Errorf("delta CRLs are unsupported")
		case ext.ObjectId.Equal(oidIssuingDistributionPoint): return fmt.Errorf("issuingDistributionPoint and indirect CRLs are unsupported")
		default:
			if bool(ext.Critical) { return fmt.Errorf("unknown critical CRL extension: %s", ext.ObjectId) }
		}
	}
	return nil
}
