package cms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

var cscaTestTime = time.Date(2026, time.December, 27, 12, 0, 0, 0, time.UTC)

type cscaTestCert struct {
	der  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func makeCscaTestCert(t *testing.T, subject string, parent *cscaTestCert, opts cscaTestOptions) cscaTestCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	notBefore, notAfter := cscaTestTime.Add(-24*time.Hour), cscaTestTime.Add(24*time.Hour)
	if opts.expired {
		notBefore, notAfter = cscaTestTime.Add(-48*time.Hour), cscaTestTime.Add(-24*time.Hour)
	}
	if opts.notYetValid {
		notBefore, notAfter = cscaTestTime.Add(24*time.Hour), cscaTestTime.Add(48*time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Country:      []string{"US"},
			Organization: []string{"I AM AI.2 Test"},
			CommonName:   subject,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		IsCA:                  opts.isCA,
		KeyUsage:              opts.keyUsage,
		MaxPathLen:            opts.maxPathLen,
		MaxPathLenZero:        opts.maxPathLenZero,
		SubjectKeyId:          []byte{byte(serial.Int64()), 0x21, 0x43, 0x65},
		AuthorityKeyId:        opts.authorityKeyID,
	}
	if len(opts.subjectKeyID) > 0 {
		tmpl.SubjectKeyId = opts.subjectKeyID
	}
	parentCert, parentKey := tmpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cscaTestCert{der: der, cert: parsed, key: key}
}

type cscaTestOptions struct {
	isCA           bool
	keyUsage       x509.KeyUsage
	maxPathLen     int
	maxPathLenZero bool
	expired        bool
	notYetValid    bool
	authorityKeyID []byte
	subjectKeyID   []byte
}

func cscaCAOptions(pathLen int) cscaTestOptions {
	return cscaTestOptions{
		isCA:           true,
		keyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		maxPathLen:     pathLen,
		maxPathLenZero: true,
	}
}

func cscaConfig() *CMSConfig {
	cfg := NewDefaultCMSConfig()
	when := cscaTestTime
	cfg.ReferenceTime = &when
	return cfg
}

func TestVerifyCscaChainValidDirectAndIntermediatePaths(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(1))
	leafDirect := makeCscaTestCert(t, "direct-csca", &root, cscaCAOptions(0))
	path, err := VerifyCscaChain(cscaConfig(), leafDirect.der, nil, root.der, CscaChainOptions{})
	if err != nil {
		t.Fatalf("direct path: %v", err)
	}
	if len(path) != 1 || !bytes.Equal(path[0], root.der) {
		t.Fatalf("direct path = %d certs; want root only", len(path))
	}

	intermediate := makeCscaTestCert(t, "intermediate", &root, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "subordinate-csca", &intermediate, cscaCAOptions(0))
	path, err = VerifyCscaChain(cscaConfig(), leaf.der, intermediate.der, root.der, CscaChainOptions{})
	if err != nil {
		t.Fatalf("intermediate path: %v", err)
	}
	if len(path) != 2 || !bytes.Equal(path[0], intermediate.der) || !bytes.Equal(path[1], root.der) {
		t.Fatalf("path order/content incorrect: got %d certs, want intermediate then root", len(path))
	}
}

func TestVerifyCscaChainRejectsMissingOrMalformedInputs(t *testing.T) {
	cfg := cscaConfig()
	tests := []struct {
		name                      string
		leaf, candidates, anchors []byte
	}{
		{"missing leaf", nil, []byte{0x30, 0x00}, []byte{0x30, 0x00}},
		{"missing explicit anchors", []byte{0x30, 0x00}, nil, nil},
		{"malformed leaf", []byte{0x01}, nil, []byte{0x30, 0x00}},
		{"malformed candidates", []byte{0x30, 0x00}, []byte{0x01}, []byte{0x30, 0x00}},
		{"malformed anchors", []byte{0x30, 0x00}, nil, []byte{0x01}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := VerifyCscaChain(cfg, tt.leaf, tt.candidates, tt.anchors, CscaChainOptions{}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestVerifyCscaChainRequiresExplicitReferenceTime(t *testing.T) {
	cfg := NewDefaultCMSConfig()
	if _, err := VerifyCscaChain(cfg, []byte{1}, nil, []byte{1}, CscaChainOptions{}); err == nil {
		t.Fatal("expected explicit reference-time error")
	}
}

func TestVerifyCscaChainRejectsInvalidSignature(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	tampered := bytes.Clone(leaf.der)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := VerifyCscaChain(cscaConfig(), tampered, nil, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected tampered signature rejection")
	}
}

func TestVerifyCscaChainRejectsExpiredIssuer(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaTestOptions{isCA: true, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, maxPathLen: 0, maxPathLenZero: true, expired: true})
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, nil, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected expired issuer rejection")
	}
}

func TestVerifyCscaChainRejectsIssuerWithoutCRLSign(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaTestOptions{isCA: true, keyUsage: x509.KeyUsageCertSign, maxPathLen: 0, maxPathLenZero: true})
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, nil, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected missing cRLSign rejection")
	}
}

func TestVerifyCscaChainRejectsNonCAIssuer(t *testing.T) {
	root := makeCscaTestCert(t, "not-ca", nil, cscaTestOptions{isCA: false, keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign})
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, nil, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected CA:FALSE rejection")
	}
}

func TestVerifyCscaChainEnforcesPathLenConstraint(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))
	intermediate := makeCscaTestCert(t, "intermediate", &root, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "leaf", &intermediate, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, intermediate.der, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected root pathLenConstraint rejection")
	}
}

func TestVerifyCscaChainDoesNotPromoteCandidatesToTrustAnchors(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))
	unrelatedRoot := makeCscaTestCert(t, "unrelated-root", nil, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, root.der, unrelatedRoot.der, CscaChainOptions{}); err == nil {
		t.Fatal("candidate must not become a trust anchor")
	}
}

func TestVerifyCscaChainEnforcesResourceLimits(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(1))
	intermediate := makeCscaTestCert(t, "intermediate", &root, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "leaf", &intermediate, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, intermediate.der, root.der, CscaChainOptions{MaxDepth: 1}); err == nil {
		t.Fatal("expected max-depth rejection")
	}
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, intermediate.der, root.der, CscaChainOptions{MaxCandidates: 1}); err == nil {
		t.Fatal("expected max-candidate rejection")
	}
}

func TestVerifyCscaChainRejectsAKISKIMismatch(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))

	// x509.CreateCertificate derives the child's AKI from the signing parent's
	// SubjectKeyId, ignoring a supplied template AuthorityKeyId. Build a second,
	// validly self-signed certificate with the same subject and public key but a
	// different SKI. The leaf signature remains valid under the same public key,
	// while its AKI no longer matches the configured anchor's SKI.
	alternateRootTemplate := *root.cert
	alternateRootTemplate.SubjectKeyId = []byte{0xde, 0xad, 0xbe, 0xef}
	alternateRootTemplate.AuthorityKeyId = nil
	alternateRootDER, err := x509.CreateCertificate(rand.Reader, &alternateRootTemplate, &alternateRootTemplate, &root.key.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(root.cert.SubjectKeyId, alternateRootTemplate.SubjectKeyId) {
		t.Fatal("test setup error: alternate root SKI must differ")
	}
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, nil, alternateRootDER, CscaChainOptions{}); err == nil {
		t.Fatal("expected AKI/SKI mismatch rejection")
	}
}

func TestVerifyCscaChainRejectsNotYetValidIssuer(t *testing.T) {
	rootOptions := cscaCAOptions(0)
	rootOptions.notYetValid = true
	root := makeCscaTestCert(t, "future-root", nil, rootOptions)
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, nil, root.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected not-yet-valid issuer rejection")
	}
}

func TestVerifyCscaChainRejectsIssuerSubjectDNMismatch(t *testing.T) {
	root := makeCscaTestCert(t, "real-root", nil, cscaCAOptions(0))
	wrongIssuerOptions := cscaCAOptions(0)
	wrongIssuerOptions.subjectKeyID = root.cert.SubjectKeyId
	wrongIssuer := makeCscaTestCert(t, "different-subject", nil, wrongIssuerOptions)
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(cscaConfig(), leaf.der, wrongIssuer.der, wrongIssuer.der, CscaChainOptions{}); err == nil {
		t.Fatal("expected issuer/subject DN mismatch rejection")
	}
}

func TestVerifyCscaChainBacktracksAcrossMultipleIssuerCandidates(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(1))
	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))

	// This candidate has the same issuer DN and SKI as the real root, but a
	// different public key. It is deliberately listed first and must be rejected
	// when the child's signature is checked; the explicit root must then succeed.
	wrongIssuerOptions := cscaCAOptions(0)
	wrongIssuerOptions.subjectKeyID = root.cert.SubjectKeyId
	wrongIssuer := makeCscaTestCert(t, "root", nil, wrongIssuerOptions)

	path, err := VerifyCscaChain(cscaConfig(), leaf.der, wrongIssuer.der, root.der, CscaChainOptions{})
	if err != nil {
		t.Fatalf("expected verifier to backtrack to valid explicit root: %v", err)
	}
	if len(path) != 1 || !bytes.Equal(path[0], root.der) {
		t.Fatalf("returned path does not end at the explicit root")
	}
}

func TestVerifyCscaChainRejectsUnknownCriticalExtension(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))

	// Re-issue the same root key and subject with an unknown critical extension.
	// The certificate remains correctly self-signed, but a strict CSCA profile
	// validator must reject an extension it cannot interpret.
	rootTemplate := *root.cert
	rootTemplate.ExtraExtensions = append(rootTemplate.ExtraExtensions, pkix.Extension{
		Id:       asn1.ObjectIdentifier{1, 2, 3, 4, 999},
		Critical: true,
		Value:    []byte{0x05, 0x00},
	})
	rootDER, err := x509.CreateCertificate(
		rand.Reader,
		&rootTemplate,
		&rootTemplate,
		&root.key.PublicKey,
		root.key,
	)
	if err != nil {
		t.Fatal(err)
	}
	root.cert, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	root.der = rootDER

	leaf := makeCscaTestCert(t, "leaf", &root, cscaCAOptions(0))
	if _, err := VerifyCscaChain(
		cscaConfig(),
		leaf.der,
		nil,
		root.der,
		CscaChainOptions{},
	); err == nil {
		t.Fatal("expected unknown critical extension rejection")
	}
}


func TestVerifyCscaChainDoesNotCountSelfIssuedIntermediateForPathLen(t *testing.T) {
	root := makeCscaTestCert(t, "root", nil, cscaCAOptions(0))
	intermediateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	// A self-issued (but not self-signed) CA certificate has the same subject
	// and issuer name. RFC 5280 pathLenConstraint does not count it.
	intermediateTemplate := &x509.Certificate{
		SerialNumber: serial,
		Subject: root.cert.Subject,
		NotBefore: cscaTestTime.Add(-24 * time.Hour),
		NotAfter: cscaTestTime.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		MaxPathLen: 0,
		MaxPathLenZero: true,
		SubjectKeyId: []byte{0x71, 0x72, 0x73, 0x74},
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, root.cert, &intermediateKey.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	intermediateParsed, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		t.Fatal(err)
	}
	intermediate := cscaTestCert{der: intermediateDER, cert: intermediateParsed, key: intermediateKey}
	leaf := makeCscaTestCert(t, "leaf", &intermediate, cscaCAOptions(0))

	path, err := VerifyCscaChain(cscaConfig(), leaf.der, intermediate.der, root.der, CscaChainOptions{})
	if err != nil {
		t.Fatalf("self-issued intermediate should not consume pathLenConstraint: %v", err)
	}
	if len(path) != 2 || !bytes.Equal(path[0], intermediate.der) || !bytes.Equal(path[1], root.der) {
		t.Fatalf("unexpected path returned: got %d certificates", len(path))
	}
}
