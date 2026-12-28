package cms

import (
	"testing"
	"time"
)

func TestVerifyCscaChainRequiresExplicitReferenceTime(t *testing.T) {
	config := NewDefaultCMSConfig()
	config.ReferenceTime = nil

	_, err := VerifyCscaChain(config, []byte{0x01}, nil, []byte{0x01}, CscaChainOptions{})
	if err == nil {
		t.Fatal("expected an explicit reference-time error")
	}
}

func TestVerifyCscaChainRejectsMissingOrMalformedInputs(t *testing.T) {
	referenceTime := time.Date(2026, time.December, 27, 12, 0, 0, 0, time.UTC)
	config := NewDefaultCMSConfig()
	config.ReferenceTime = &referenceTime

	tests := []struct {
		name       string
		leaf       []byte
		candidates []byte
		anchors    []byte
	}{
		{name: "missing leaf", candidates: []byte{0x30, 0x00}, anchors: []byte{0x30, 0x00}},
		{name: "missing explicit anchors", leaf: []byte{0x30, 0x00}},
		{name: "malformed leaf", leaf: []byte{0x01}, anchors: []byte{0x30, 0x00}},
		{name: "malformed candidates", leaf: []byte{0x30, 0x00}, candidates: []byte{0x01}, anchors: []byte{0x30, 0x00}},
		{name: "malformed anchors", leaf: []byte{0x30, 0x00}, anchors: []byte{0x01}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := VerifyCscaChain(config, tt.leaf, tt.candidates, tt.anchors, CscaChainOptions{}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
