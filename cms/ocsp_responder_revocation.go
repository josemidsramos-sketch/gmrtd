package cms

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"time"
)

// AuthorizeOCSPResponderWithCRL applies the strict delegated-responder policy.
// The supplied issuer must already be independently trusted. For a delegated
// responder, a current, issuer-signed CRL is mandatory and must report the
// responder certificate as good. The id-pkix-ocsp-nocheck extension is
// deliberately not used to bypass this product policy.
func AuthorizeOCSPResponderWithCRL(config *CMSConfig, responder, issuer *Certificate, referenceTime time.Time, crlDER []byte) error {
	if err := AuthorizeOCSPResponder(config, responder, issuer, referenceTime); err != nil {
		return err
	}
	if bytes.Equal(responder.Raw, issuer.Raw) {
		// The issuer's own revocation status belongs to the caller's prior
		// trust-chain validation, not to a CRL it issued for its children.
		return nil
	}
	if len(crlDER) == 0 {
		return fmt.Errorf("delegated OCSP responder requires an issuer CRL")
	}
	local := *config
	local.ReferenceTime = &referenceTime
	status, err := VerifyCertificateRevocation(&local, crlDER, issuer, responder.TbsCertificate.SerialNumber)
	if err != nil {
		return fmt.Errorf("verify delegated OCSP responder revocation status: %w", err)
	}
	if status != CRLStatusGood {
		return fmt.Errorf("delegated OCSP responder is not good according to issuer CRL: %s", status)
	}
	return nil
}

// VerifyAndEvaluateOCSPResponseWithCRL is the strict authenticated entry point
// for deployments using delegated OCSP responders. It requires a valid issuer
// CRL for delegated responders; issuer-as-responder continues to rely on the
// caller's independently validated issuer chain.
func VerifyAndEvaluateOCSPResponseWithCRL(config *CMSConfig, basic *BasicOCSPResponse, certificate, issuer, responder *Certificate, referenceTime time.Time, crlDER []byte) (OCSPStatus, error) {
	if basic == nil || len(basic.TBSResponseData.Raw) == 0 {
		return OCSPStatusUnknown, fmt.Errorf("OCSP signed ResponseData DER is required")
	}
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
	if err := AuthorizeOCSPResponderWithCRL(config, responder, issuer, referenceTime, crlDER); err != nil {
		return OCSPStatusUnknown, err
	}
	if err := VerifyOCSPResponseSignature(config, &authenticated, responder); err != nil {
		return OCSPStatusUnknown, err
	}
	return EvaluateOCSPCertStatus(config, &authenticated, certificate, issuer, referenceTime)
}
