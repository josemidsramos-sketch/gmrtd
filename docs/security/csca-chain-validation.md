# CSCA chain validation: design constraints

Status: design note; implementation is not yet approved for production.

## Scope

Define the trust boundary for validating eMRTD Document Signer Certificates (DSCs) against explicitly provisioned CSCA trust anchors. This note does not claim ICAO PKD conformance, revocation validation, or passport-chip authentication.

## Findings in the current Gmrtd CMS implementation

- `Certificate.VerifyWithConfig` locates a parent using the child's AKI key identifier and the supplied `CertPool.BySKI`.
- The selected parent is checked for CA basic constraints, keyCertSign, critical extensions, validity (when ReferenceTime is set), and cryptographic signature.
- The method returns after finding one valid parent. It is a single-parent step, not a complete path-building operation with a proven terminal trust anchor.
- `CertPool` is a lookup interface. Its documentation says lookups do not validate signatures, validity periods, or extensions.
- `CreateCertPoolFromSignedData` verifies the CMS Master List signer using the supplied root certificate, then imports the Master List certificates into a pool. Those imported certificates are candidates; this operation does not individually authorize every imported CSCA as a trust anchor.
- The CMS package documents that revocation checks are not supported.

## Required trust model

Keep these sets separate:

1. **Trust anchors**: only CSCA certificates authenticated and provisioned out-of-band under the application's explicit trust policy.
2. **Untrusted candidates**: certificates obtained from a signed Master List or another configured distribution channel. A valid CMS signature authenticates the distribution envelope under its signer trust anchor; it does not automatically make every enclosed certificate a trust anchor.
3. **Path certificates**: CSCA link certificates or other CA certificates that may connect a candidate to an already trusted anchor. They remain untrusted until their signatures and constraints are validated along the path.

A path is accepted only when every child-to-parent edge is cryptographically verified and the final certificate matches an explicitly configured trust anchor under the chosen anchor-matching rule. A self-issued or self-signed certificate is not trusted merely because it is self-issued or self-signed.

## Validation requirements before implementation

- Compare child Issuer name with parent Subject name using a standards-aware distinguished-name comparison; do not rely on AKI/SKI alone.
- Check AKI/SKI linkage and, when present, authority issuer/serial constraints.
- Verify each certificate signature using the issuer public key.
- Enforce validity at an explicit reference time for every certificate in the path.
- Enforce CA basicConstraints, keyCertSign, pathLenConstraint, and critical-extension handling at every CA hop.
- Detect loops and cap path depth and candidate count.
- Terminate only at an exact configured trust anchor (or a separately documented, cryptographically justified anchor-equivalence rule).
- Do not silently promote certificates from the Master List to trust anchors.
- Report revocation as **not checked** until a separate CRL/OCSP implementation validates it with appropriate historical semantics.
- Apply ICAO CSCA policy, certificate profile, country and rollover rules separately from generic X.509 path construction.

## Required tests

Positive:
- Directly issued DSC to an explicit CSCA anchor.
- DSC through a valid CSCA link certificate to an explicit anchor.
- Cross-signing with more than one candidate parent, selecting only a fully valid path.

Negative:
- Correct AKI/SKI but mismatched Issuer/Subject names.
- Incorrect issuer key or altered certificate signature.
- Expired and not-yet-valid certificates at the chosen reference time.
- Parent without CA:TRUE or keyCertSign.
- pathLenConstraint violation.
- Unknown critical extension.
- Link certificate whose apparent parent is not connected to an explicit anchor.
- Self-signed certificate supplied only as an untrusted candidate.
- Cyclic candidate graph and excessive path depth.
- Revocation status unavailable: result must not claim "not revoked".

## Acceptance criteria

The implementation must expose separate outcomes for:
- structural/profile assessment;
- cryptographic path validation to an explicit anchor;
- Master List CMS signer validation;
- revocation status;
- ICAO-specific policy assessment.

No single "valid passport" or "trusted CSCA" status may be inferred from only one of these layers. Unit tests must use synthetic keys/certificates and include negative cases. Official/public test material may be added only with its source, terms of use, provenance, and expected validation result documented.

## Current status

This is a design note only. No chain-validation implementation, CRL/OCSP validation, official ICAO trust-anchor provisioning, or physical passport/NFC test is claimed by this document.
