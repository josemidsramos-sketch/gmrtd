package cms

import (
	"testing"
)

func TestVerifyCscaChainRequiresSeparatedInputs(t *testing.T) {
	tests := []struct {
		name       string
		leaf       []byte
		candidates []byte
		anchors    []byte
	}{
		{name: "missing leaf", candidates: []byte{0x30, 0x00}, anchors: []byte{0x30, 0x00}},
		{name: "missing candidates", leaf: []byte{0x30, 0x00}, anchors: []byte{0x30, 0x00}},
		{name: "missing explicit anchors", leaf: []byte{0x30, 0x00}, candidates: []byte{0x30, 0x00}},
		{name: "malformed leaf", leaf: []byte{0x01}, candidates: []byte{0x30, 0x00}, anchors: []byte{0x30, 0x00}},
		{name: "malformed candidates", leaf: []byte{0x30, 0x00}, candidates: []byte{0x01}, anchors: []byte{0x30, 0x00}},
		{name: "malformed anchors", leaf: []byte{0x30, 0x00}, candidates: []byte{0x30, 0x00}, anchors: []byte{0x01}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := VerifyCscaChain(nil, tt.leaf, tt.candidates, tt.anchors, CscaChainOptions{}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestVerifyCscaChainEnforcesCandidateLimit(t *testing.T) {
	_, err := VerifyCscaChain(nil, []byte{0x30, 0x00}, []byte{0x30, 0x00}, []byte{0x30, 0x00}, CscaChainOptions{MaxCandidates: 1})
	if err == nil {
		t.Fatal("expected candidate limit error")
	}
}
