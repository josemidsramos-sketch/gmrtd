package cms

import (
	"bytes"
	"crypto/sha256"
	"fmt"
)

// CscaChainOptions bounds path construction. Zero values select conservative defaults.
type CscaChainOptions struct {
	MaxDepth      int
	MaxCandidates int
}

// VerifyCscaChain builds and verifies a certificate path from leaf to an explicitly
// provisioned trust anchor. Candidates (including certificates from a Master List)
// are never promoted to trust anchors. The returned path is ordered issuer-first and
// includes the matched trust anchor. This function does not perform CRL/OCSP checks.
func VerifyCscaChain(config *CMSConfig, leafDER, candidateDER, trustAnchorDER []byte, options CscaChainOptions) ([][]byte, error) {
	if config == nil {
		config = NewDefaultCMSConfig()
	} else {
		configCopy := *config
		config = &configCopy
	}
	if config.ReferenceTime == nil || config.ReferenceTime.IsZero() {
		return nil, fmt.Errorf("an explicit, non-zero reference time is required")
	}
	if len(leafDER) == 0 || len(trustAnchorDER) == 0 {
		return nil, fmt.Errorf("leaf and explicit trust-anchor DER are required")
	}
	if options.MaxDepth <= 0 {
		options.MaxDepth = 8
	}
	if options.MaxCandidates <= 0 {
		options.MaxCandidates = 256
	}

	leafCerts, err := ParseCertificates(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	if len(leafCerts) != 1 {
		return nil, fmt.Errorf("leaf must contain exactly one certificate")
	}
	var candidates []Certificate
	if len(candidateDER) > 0 {
		candidates, err = ParseCertificates(candidateDER)
		if err != nil {
			return nil, fmt.Errorf("parse candidate certificates: %w", err)
		}
	}
	anchors, err := ParseCertificates(trustAnchorDER)
	if err != nil {
		return nil, fmt.Errorf("parse explicit trust anchors: %w", err)
	}
	if len(anchors) == 0 {
		return nil, fmt.Errorf("at least one explicit trust anchor is required")
	}
	if len(candidates)+len(anchors) > options.MaxCandidates {
		return nil, fmt.Errorf("certificate candidate limit exceeded")
	}
	for i := range anchors {
		if err := validateCscaCAProfile(config, &anchors[i]); err != nil {
			return nil, fmt.Errorf("invalid configured trust anchor %d: %w", i, err)
		}
	}

	visited := make(map[[32]byte]bool)
	var walk func(Certificate, int, int) ([][]byte, error)
	walk = func(current Certificate, depth, caBelow int) ([][]byte, error) {
		if depth >= options.MaxDepth {
			return nil, fmt.Errorf("certificate path depth limit exceeded")
		}
		currentID := sha256.Sum256(current.Raw)
		if visited[currentID] {
			return nil, fmt.Errorf("certificate path cycle detected")
		}
		visited[currentID] = true
		defer delete(visited, currentID)

		aki, err := current.TbsCertificate.Extensions.AuthorityKeyIdentifier()
		if err != nil {
			return nil, fmt.Errorf("parse child AKI: %w", err)
		}
		if aki == nil || len(aki.KeyIdentifier) == 0 {
			return nil, fmt.Errorf("child certificate has no AKI keyIdentifier")
		}
		if len(aki.AuthorityCertIssuer) > 0 || len(aki.AuthorityCertSerialNumber) > 0 {
			return nil, fmt.Errorf("AKI authorityCertIssuer/serial matching is not supported; refusing ambiguous path")
		}

		allIssuers := make([]Certificate, 0, len(candidates)+len(anchors))
		allIssuers = append(allIssuers, candidates...)
		allIssuers = append(allIssuers, anchors...)
		parents := make([]Certificate, 0)
		for _, poolCert := range allIssuers {
			ski, skiErr := poolCert.TbsCertificate.Extensions.SubjectKeyIdentifier()
			if skiErr != nil {
				return nil, fmt.Errorf("parse candidate SKI: %w", skiErr)
			}
			if ski != nil && bytes.Equal(*ski, aki.KeyIdentifier) {
				parents = append(parents, poolCert)
			}
		}
		if len(parents) == 0 {
			return nil, fmt.Errorf("no issuer candidate matches child AKI")
		}

		childIssuer, err := ParseRDNSequence(current.TbsCertificate.Issuer.FullBytes)
		if err != nil {
			return nil, fmt.Errorf("parse child issuer DN: %w", err)
		}
		var lastErr error
		for i := range parents {
			parent := &parents[i]
			parentID := sha256.Sum256(parent.Raw)
			if visited[parentID] {
				continue
			}
			parentSubject, parseErr := ParseRDNSequence(parent.TbsCertificate.Subject.FullBytes)
			if parseErr != nil || !childIssuer.Equal(*parentSubject) {
				lastErr = fmt.Errorf("issuer/subject distinguished names do not match")
				continue
			}
			if err := checkCscaPathLen(parent, caBelow); err != nil {
				lastErr = err
				continue
			}

			isAnchor := false
			for j := range anchors {
				if bytes.Equal(parent.Raw, anchors[j].Raw) {
					isAnchor = true
					break
				}
			}
			pool := &GenericCertPool{}
			pool.AddCerts([]Certificate{*parent})
			if _, verifyErr := current.VerifyWithConfig(config, pool); verifyErr != nil {
				lastErr = verifyErr
				continue
			}
			if isAnchor {
				return [][]byte{bytes.Clone(parent.Raw)}, nil
			}
			rest, walkErr := walk(*parent, depth+1, caBelow+1)
			if walkErr != nil {
				lastErr = walkErr
				continue
			}
			return append([][]byte{bytes.Clone(parent.Raw)}, rest...), nil
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no valid path to an explicitly configured trust anchor")
	}

	return walk(leafCerts[0], 0, 0)
}

func validateCscaCAProfile(config *CMSConfig, cert *Certificate) error {
	if unrecognized := cert.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
		return fmt.Errorf("unrecognized critical extension %s", unrecognized[0].ObjectId)
	}
	bc, err := cert.TbsCertificate.Extensions.BasicConstraints()
	if err != nil {
		return fmt.Errorf("parse basicConstraints: %w", err)
	}
	if bc == nil || !bc.IsCA {
		return fmt.Errorf("trust anchor is not marked CA:TRUE")
	}
	ku, err := cert.TbsCertificate.Extensions.KeyUsage()
	if err != nil {
		return fmt.Errorf("parse keyUsage: %w", err)
	}
	if ku == nil || !ku.HasBit(KeyUsageKeyCertSign) || !ku.HasBit(KeyUsageCRLSign) {
		return fmt.Errorf("trust anchor must include keyCertSign and cRLSign")
	}
	return checkValidityPeriod(cert.TbsCertificate.Validity, config.ReferenceTime)
}

func checkCscaPathLen(parent *Certificate, subordinateCAs int) error {
	bc, err := parent.TbsCertificate.Extensions.BasicConstraints()
	if err != nil {
		return fmt.Errorf("parse issuer basicConstraints: %w", err)
	}
	if bc == nil || !bc.IsCA {
		return fmt.Errorf("issuer is not a CA")
	}
	if bc.MaxPathLen >= 0 && subordinateCAs > bc.MaxPathLen {
		return fmt.Errorf("issuer pathLenConstraint exceeded: limit %d, subordinate CA count %d", bc.MaxPathLen, subordinateCAs)
	}
	return nil
}
