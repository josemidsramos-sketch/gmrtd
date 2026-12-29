# OCSP validation implementation plan

## Status

Implementation is present in this branch as a proposed, isolated change. It includes OCSP response parsing, CertID/status evaluation, freshness checks, responder authorization, and BasicOCSPResponse signature verification. This is not yet a validated or production-approved implementation: CI and independent security review are still required, and no revocation decision should be relied upon until those gates pass.

This branch is isolated from the default branch and starts at the CRL work currently proposed in PR #6. It must remain unmerged until implementation and CI evidence are reviewed.

## Existing Gmrtd primitives confirmed in the code

The implementation should stay inside package `cms` and reuse:

- `CMSConfig.Parser` for strict ASN.1 decoding.
- `CMSConfig.Hasher` / `CryptoHashByOid` for CertID hashes and signed response data.
- `AlgorithmIdentifier.signatureVerifier` and its `verify` method for BasicOCSPResponse signatures.
- `Certificate.VerifyWithConfig` and `CertPool` for responder certificate path verification.
- `Certificate.TbsCertificate.Extensions` for KeyUsage, EKU, validity, and critical-extension checks.
- Explicit `CMSConfig.ReferenceTime`; no implicit wall-clock decision in the validation core.

Do not replace these with Go standard-library X.509 signature/path validation as a shortcut. That could reject algorithms supported by Gmrtd or create inconsistent trust behavior.

## Current implemented API surface

The current branch implements the following lower-level functions in package `cms`:

- `ParseOCSPResponse(responseDER []byte)`: parses the outer response and BasicOCSPResponse, rejects trailing data and unsupported response types.
- `MatchOCSPCertID(config, id, certificate, issuer)`: checks serial, issuer-name hash, and issuer-key hash.
- `ParseOCSPSingleResponseStatus(status)`: decodes good, revoked, and unknown status choices.
- `ParseOCSPRevokedInfo(status)`: preserves the revocation timestamp and optional RFC 6960 reason code; the compatibility status parser continues to return the timestamp.
- `ValidateOCSPFreshness(producedAt, thisUpdate, nextUpdate, referenceTime)`: applies the current conservative policy requiring nextUpdate. It permits RFC 6960 pre-produced responses where `producedAt` precedes `thisUpdate`, provided the reference time falls within the `thisUpdate` / `nextUpdate` interval.
- `EvaluateOCSPCertStatus(config, basic, certificate, issuer, referenceTime)`: selects exactly one matching SingleResponse and evaluates its status; this function alone does not authenticate the response.
- `MatchOCSPResponderID(config, responderID, responder)`: matches byName or byKey.
- `AuthorizeOCSPResponder(config, responder, issuer, referenceTime)`: authorizes the issuer itself or a directly delegated responder.
- `VerifyOCSPResponseSignature(config, basic, responder)`: verifies the signature over the exact ResponseData DER.
- `VerifyAndEvaluateOCSPResponse(config, basic, certificate, issuer, responder, referenceTime)`: combines issuer-responder authorization, signature verification, and status evaluation. It now fails closed for delegated responders.
- `AuthorizeOCSPResponderWithCRL(config, responder, issuer, referenceTime, crlDER)`: applies the strict delegated-responder policy, requiring a current issuer-signed CRL that reports the delegated certificate as good.
- `VerifyAndEvaluateOCSPResponseWithCRL(config, basic, certificate, issuer, responder, referenceTime, crlDER)`: strict authenticated entry point for delegated responders, combining CRL-backed responder authorization, signature verification, and status evaluation.

There is not yet a single convenience function named `VerifyCertificateOCSP`. The caller must parse the response, supply the independently trusted issuer and responder certificate, and use the authenticated combined entry point. No network fetch or automatic trust-anchor discovery is performed.

## Required validation sequence

1. Strictly parse the outer `OCSPResponse`; reject trailing bytes, unsupported response status, missing response bytes, and unsupported response type.
2. Strictly parse `BasicOCSPResponse`, retaining the exact DER bytes of `ResponseData` for signature verification.
3. Require exactly one unambiguous `SingleResponse` matching the target certificate's `CertID`. Reject duplicate matching responses and ambiguous matches.
4. Compute the issuer name hash from the DER-encoded issuer subject Name and the issuer key hash from the subjectPublicKey BIT STRING contents (not the complete SubjectPublicKeyInfo). Use the hash algorithm named in CertID through the configured Gmrtd hasher.
5. Compare the CertID serial number exactly with the target certificate serial.
6. Verify the BasicOCSPResponse signature using the existing Gmrtd signature verifier over the exact DER `ResponseData`.
7. The current API requires the caller to supply the responder certificate explicitly. It does not extract, select, or validate certificates embedded in `BasicOCSPResponse`; embedded-certificate resolution remains unimplemented. Never trust an embedded certificate merely because it is embedded.
8. For a delegated responder supplied by the caller, verify its certificate path to the supplied issuer at the explicit reference time, require the OCSP Signing EKU (1.3.6.1.5.5.7.3.9), enforce `digitalSignature` KeyUsage and validity, and verify that it is directly issued by the supplied issuer. Indirect delegation is not implemented. The `id-pkix-ocsp-nocheck` extension (1.3.6.1.5.5.7.48.1.5) is deliberately ignored as a bypass: this product policy always requires a current issuer-signed CRL for delegated responder certificates. `AuthorizeOCSPResponderWithCRL` and `VerifyAndEvaluateOCSPResponseWithCRL` enforce this policy and fail closed if the CRL is missing, stale, invalid, or reports the responder as revoked. The older `VerifyAndEvaluateOCSPResponse` entry point rejects delegated responders so it cannot silently skip the revocation check. The issuer-as-responder case relies on the caller's independently validated issuer chain. Both the responder and issuer must retain their original parsed DER; empty raw certificate encodings are rejected to prevent an empty-value equality check from treating two incomplete objects as the same certificate.
9. Validate `producedAt`, `thisUpdate`, and optional `nextUpdate` against the explicit reference time. `producedAt` may precede `thisUpdate` because RFC 6960 permits pre-produced responses. The current product policy conservatively rejects absent `nextUpdate`, although RFC 6960 permits its omission; this is an explicit interoperability restriction, not a protocol requirement.
10. Preserve revocation time and reason when status is revoked. Interpret `revoked` at the requested historical reference time, not simply by the current wall clock.
11. Return `good` only after signature, signer authorization, CertID, and freshness checks all pass. Return `unknown` with an error for malformed, unsupported, stale, unauthenticated, conflicting, or inconclusive evidence. A well-formed, authenticated OCSP `unknown` CertStatus is returned as `unknown` without treating that protocol status as a parser or verification error.

## ASN.1 structures to add

Implement RFC 6960 structures locally in `cms/ocsp.go`, keeping signed and nested values as `asn1.RawValue` / `asn1.RawContent` where exact DER is required:

- `OCSPResponse`, `ResponseBytes`
- `BasicOCSPResponse`
- `ResponseData`, `ResponderID`
- `SingleResponse`, `CertID`
- `CertStatus` CHOICE
- `RevokedInfo`
- `OCSPExtension` and response/single-response extension containers

Validate CHOICE tags and reject unsupported critical extensions. Do not treat an unrecognized response extension as harmless when critical.

## Security and interoperability constraints

- No network access inside the cryptographic core.
- No automatic promotion of response-embedded certificates to trust anchors.
- Reject unsupported hash/signature algorithms and non-NULL/non-absent CertID hash AlgorithmIdentifier parameters, malformed DER, duplicate extensions, duplicate matching SingleResponses, and all critical OCSP response/single-response extensions until explicit support and semantics are implemented. Non-octet-aligned issuer/responder public-key BIT STRING values are rejected.
- Enforce a bounded response size. Embedded-certificate count is not currently parsed or bounded because embedded-certificate extraction and selection are not implemented.
- Do not accept a delegated responder solely because its subject name matches the ResponderID; verify its certificate and authorization.
- Do not confuse OCSP response signature validity with trust in the responder.
- The `id-pkix-ocsp-nocheck` extension is not currently interpreted. It does not cause this implementation to skip or satisfy responder-certificate revocation validation; that validation is not implemented and remains an explicit limitation.
- The authenticated combined entry point re-decodes the exact signed `ResponseData` DER before evaluation, so mutable decoded fields cannot diverge from the bytes whose signature was verified.
- A `good` OCSP status is not proof of full ePassport authentication, Passive Authentication, NFC chip authenticity, or document-holder identity.

## Required tests before implementation can be considered complete

Use synthetic certificates and OCSP responses only; no personal passport data is required.

- Valid issuer-signed response: good, revoked, and unknown (end-to-end authenticated tests for all three statuses are now added; execution remains pending).
- End-to-end rejection of a tampered issuer-signed OCSP response signature and tampered signed ResponseData DER (tests added; execution remains pending).
- Valid delegated responder with OCSP Signing EKU.
- Delegated responder without OCSP Signing EKU.
- Untrusted, expired, not-yet-valid, or revoked responder certificate (explicit validity tests are present; CRL-backed delegated-responder good/revoked/missing-CRL tests have now been added; execution remains pending).
- Tampered response signature, tampered signed ResponseData DER, and wrong signer (authenticated-entry-point tampering regression test added).
- Wrong issuer name hash, wrong issuer key hash, wrong serial, unsupported CertID hash.
- Stale response, future thisUpdate, future producedAt, valid pre-produced response (`producedAt` before `thisUpdate`), and missing nextUpdate. CRL validity also treats `nextUpdate` as an exclusive boundary; a regression test rejects a CRL at the exact `nextUpdate` instant.
- Duplicate matching SingleResponses and conflicting statuses.
- Unknown critical extensions and malformed/trailing DER.
- End-to-end authenticated `unknown` status (test added; execution remains pending).
- Unsupported response type and unsuccessful outer response status.
- Resource-limit tests for oversized response and excessive embedded certificates. Embedded responder-certificate extraction/selection remains unimplemented.
- Historical validation around revocationTime.

## Acceptance criteria

The implementation is not complete until all tests run in CI on the exact head commit, all failures are resolved, and the PR description accurately lists supported and rejected cases. No merge or deployment is authorized by this plan.
