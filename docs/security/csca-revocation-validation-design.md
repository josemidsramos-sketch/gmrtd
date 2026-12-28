# CSCA certificate revocation validation design

## Status

Design only. This document does not implement CRL or OCSP validation and does not change the behavior of `VerifyCscaChain`.

The work is based on the bounded CSCA path builder in PR #4. The current verifier explicitly does not perform revocation checks.

## Goals

Define a separately testable revocation-validation layer for CSCA certificates in an ePassport trust chain. The layer must distinguish:

- **Good / not revoked**: supported evidence was successfully validated for the requested certificate and reference time.
- **Revoked**: validated evidence explicitly identifies the certificate as revoked at the relevant time.
- **Unknown / indeterminate**: evidence is missing, stale, malformed, unsupported, inconsistent, or cannot be authenticated.

Unknown must never be silently converted to good.

## Trust and time requirements

1. Revocation evidence must be authenticated using the issuer certificate and the applicable certificate-signing / CRL-signing authorization.
2. The issuer must be linked to the already validated CSCA path. A certificate found in a candidate pool or Master List is not automatically a trust anchor.
3. Validation must use an explicit reference time, not the machine's implicit current time.
4. Check the evidence validity window, including thisUpdate and nextUpdate where present, with documented policy for absent nextUpdate.
5. Check issuer name, authority key identifier where available, signature algorithm policy, signature, and scope before interpreting status.
6. A CRL or OCSP response must not be accepted merely because it parses.
7. Revocation effective time and reason must be retained as evidence; do not erase historical status when validating a past reference time.

## CRL requirements (RFC 5280)

- Parse DER CRLs with strict trailing-data handling.
- Verify the CRL signature using the authorized issuer public key.
- Match the CRL issuer to the certificate issuer and check AKI/SKI where present.
- Validate thisUpdate / nextUpdate against the explicit reference time.
- Check CRL number and delta CRL indicator. Until base/delta CRL processing is implemented and tested, reject unsupported delta CRLs rather than treating them as complete.
- Respect issuingDistributionPoint scope and indirect-CRL semantics. Reject unsupported scope forms rather than applying a CRL outside its scope.
- Match the certificate serial number and preserve revocationDate and reasonCode.
- Define and test policy for missing, stale, duplicate, conflicting, and out-of-order CRLs.

## OCSP requirements (RFC 6960)

- Parse OCSP requests/responses with strict DER handling.
- Require a successful response status and a supported BasicOCSPResponse.
- Verify the response signature and authorize the responder (issuer itself or a valid delegated responder with the required OCSP-signing EKU and a valid chain to the issuer).
- Match CertID using the correct hash algorithm, issuer name hash, issuer key hash, and certificate serial number.
- Validate producedAt, thisUpdate, nextUpdate, and revocationTime against the explicit reference time and configured clock-skew policy.
- Handle good, revoked, and unknown distinctly.
- Reject unsupported response extensions, nonce behavior, or responder authorization cases until implemented and covered by tests.

## API and architecture constraints

- Keep network retrieval outside the cryptographic verifier. The core validator should accept caller-supplied DER evidence and return a structured result.
- Keep retrieval, caching, and policy decisions in a separate adapter/service layer.
- Do not make network requests implicitly during certificate-path construction.
- Expose the evidence source, evidence fingerprint, issuer identity, evaluated reference time, status, and reason in the result.
- Make the policy explicit: require CRL, require OCSP, either source, or a documented combination. Conflicting validated evidence must not be resolved silently.
- Preserve the existing chain API behavior until a separately reviewed integration change is authorized.

## Minimum test matrix

Use synthetic certificates and generated signed evidence:

- valid CRL, revoked serial, and non-revoked serial;
- invalid CRL signature and wrong issuer;
- stale and not-yet-valid CRLs;
- CRL AKI/SKI mismatch;
- delta CRL and indirect CRL rejection until supported;
- valid OCSP good/revoked/unknown;
- invalid OCSP signature and unauthorized delegated responder;
- CertID issuer-name/key hash and serial mismatch;
- stale/not-yet-valid OCSP response;
- malformed DER, trailing bytes, unsupported critical extensions;
- historical reference-time behavior;
- missing evidence and conflicting CRL/OCSP evidence;
- resource limits and fuzz tests for parsers.

## Acceptance criteria

Implementation is not complete until:

1. All supported evidence is cryptographically authenticated and correctly scoped.
2. Unknown or unsupported evidence cannot produce a good result.
3. Tests cover positive, negative, malformed, and historical cases.
4. CI passes on the isolated branch.
5. Integration with `VerifyCscaChain` is reviewed separately and does not silently change existing callers.
6. No claim of full ePassport authentication is made; DSC/SOD Passive Authentication and chip protocols remain separate validation stages.

## References

- RFC 5280 — Internet X.509 Public Key Infrastructure Certificate and CRL Profile.
- RFC 6960 — X.509 Internet Public Key Infrastructure Online Certificate Status Protocol (OCSP).
- ICAO Doc 9303, Part 12 — Public Key Infrastructure for MRTDs.
