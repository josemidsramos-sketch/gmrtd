package mobile

import (
	"fmt"
	"strings"
	"time"

	"github.com/gmrtd/gmrtd/cms"
	"github.com/gmrtd/gmrtd/oid"
)

// CscaCertificateAssessment is a profile assessment, not a trust decision.
// A passing result means only that the certificate satisfies the local structural
// checks below. It does not authenticate its source or establish ICAO authorization.
type CscaCertificateAssessment struct {
	FingerprintSHA256 string
	Country           string
	Kind              string
	AcceptedProfile   bool
	Findings          []string
}

// AssessCscaCertificates applies conservative structural checks to concatenated
// DER CSCA certificates. referenceTime is mandatory so validity is never silently
// skipped. A link certificate is reported separately from a self-issued candidate;
// this function does not build or authenticate either chain.
func AssessCscaCertificates(certificatesDER []byte, referenceTime time.Time) ([]CscaCertificateAssessment, error) {
	if len(certificatesDER) == 0 {
		return nil, fmt.Errorf("CSCA certificate input must not be empty")
	}
	if referenceTime.IsZero() {
		return nil, fmt.Errorf("CSCA reference time must be specified")
	}

	certificates, err := cms.ParseCertificates(certificatesDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSCA certificates: %w", err)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("no CSCA certificates found")
	}

	out := make([]CscaCertificateAssessment, 0, len(certificates))
	for i := range certificates {
		cert := &certificates[i]
		assessment := CscaCertificateAssessment{
			FingerprintSHA256: cert.Info().FingerprintSHA256,
			Kind:              "unclassified",
		}
		addFinding := func(message string) {
			assessment.Findings = append(assessment.Findings, message)
		}

		basicConstraints, bcErr := cert.TbsCertificate.Extensions.BasicConstraints()
		if bcErr != nil {
			addFinding("basicConstraints extension is malformed")
		} else if basicConstraints == nil || !basicConstraints.IsCA {
			addFinding("basicConstraints must assert CA:TRUE")
		}

		keyUsage, kuErr := cert.TbsCertificate.Extensions.KeyUsage()
		if kuErr != nil {
			addFinding("keyUsage extension is malformed")
		} else if keyUsage == nil {
			addFinding("keyUsage extension is missing")
		} else {
			if !keyUsage.HasBit(cms.KeyUsageKeyCertSign) {
				addFinding("keyUsage must include keyCertSign")
			}
			if !keyUsage.HasBit(cms.KeyUsageCRLSign) {
				addFinding("keyUsage must include cRLSign")
			}
		}

		subject, subjectErr := cert.TbsCertificate.SubjectRDN()
		if subjectErr != nil {
			addFinding("subject name is malformed")
		} else {
			country := strings.ToUpper(string(subject.ByOID(oid.OidCountryName)))
			assessment.Country = country
			if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
				addFinding("subject countryName must contain a two-letter country code")
			}
		}

		ski, skiErr := cert.TbsCertificate.Extensions.SubjectKeyIdentifier()
		if skiErr != nil || ski == nil || len(*ski) == 0 {
			addFinding("subjectKeyIdentifier is missing or malformed")
		}
		aki, akiErr := cert.TbsCertificate.Extensions.AuthorityKeyIdentifier()
		if akiErr != nil || aki == nil || len(aki.KeyIdentifier) == 0 {
			addFinding("authorityKeyIdentifier is missing or malformed")
		}

		issuer, issuerErr := cert.TbsCertificate.IssuerRDN()
		if issuerErr != nil || subjectErr != nil {
			addFinding("issuer or subject name is malformed")
		} else if subject.Equal(*issuer) {
			assessment.Kind = "self-issued-csca-candidate"
		} else {
			assessment.Kind = "link-certificate-candidate"
		}

		if unrecognized := cert.TbsCertificate.Extensions.UnrecognizedCriticalExtensions(); len(unrecognized) > 0 {
			addFinding(fmt.Sprintf("unrecognized critical extension: %s", unrecognized[0].ObjectId.String()))
		}

		notBefore, notAfter, validityErr := cert.TbsCertificate.Validity.Parse()
		if validityErr != nil {
			addFinding("validity period is malformed")
		} else {
			if referenceTime.Before(notBefore) {
				addFinding("certificate is not yet valid at the reference time")
			}
			if referenceTime.After(notAfter) {
				addFinding("certificate is expired at the reference time")
			}
		}

		assessment.AcceptedProfile = len(assessment.Findings) == 0
		out = append(out, assessment)
	}
	return out, nil
}
