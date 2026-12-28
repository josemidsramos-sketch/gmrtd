package mobile

import (
	"os"
	"testing"
)

func readMasterListFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %q: %v", path, err)
	}
	return data
}

func TestNewVerifierWithSignedCscaMasterList(t *testing.T) {
	masterList := readMasterListFixture(t, "../cms/master_list/DE_ML_2026-12-03-10-19-33.ml")
	trustAnchor := readMasterListFixture(t, "../cms/master_list/DE_ROOT_CA_CSCA07.cer")

	verifier, err := NewVerifierWithSignedCscaMasterList(masterList, trustAnchor)
	if err != nil {
		t.Fatalf("NewVerifierWithSignedCscaMasterList: %v", err)
	}
	if verifier == nil || verifier.cscaCertPool == nil {
		t.Fatal("expected verifier with verified CSCA pool")
	}
	if got := len(verifier.cscaCertPool.All()); got == 0 {
		t.Fatal("expected CSCA certificates from signed Master List")
	}
}

func TestNewSignedCscaMasterListRejectsInvalidInputs(t *testing.T) {
	validMasterList := readMasterListFixture(t, "../cms/master_list/DE_ML_2026-12-03-10-19-33.ml")
	validTrustAnchor := readMasterListFixture(t, "../cms/master_list/DE_ROOT_CA_CSCA07.cer")
	wrongTrustAnchor := readMasterListFixture(t, "../cms/testdata/master-list-test-root.cer")

	tests := []struct {
		name       string
		masterList []byte
		root       []byte
	}{
		{name: "empty master list", masterList: nil, root: validTrustAnchor},
		{name: "empty trust anchor", masterList: validMasterList, root: nil},
		{name: "wrong trust anchor", masterList: validMasterList, root: wrongTrustAnchor},
		{name: "malformed master list", masterList: []byte{0x30, 0x01, 0x00}, root: validTrustAnchor},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewVerifierWithSignedCscaMasterList(tt.masterList, tt.root); err == nil {
				t.Fatal("expected Master List verification failure")
			}
		})
	}
}

func TestNewReaderWithSignedCscaMasterList(t *testing.T) {
	masterList := readMasterListFixture(t, "../cms/master_list/DE_ML_2026-12-03-10-19-33.ml")
	trustAnchor := readMasterListFixture(t, "../cms/master_list/DE_ROOT_CA_CSCA07.cer")

	reader, err := NewReaderWithSignedCscaMasterList(nil, nil, masterList, trustAnchor)
	if err != nil {
		t.Fatalf("NewReaderWithSignedCscaMasterList: %v", err)
	}
	if reader == nil || reader.cscaCertPool == nil {
		t.Fatal("expected reader with verified CSCA pool")
	}
	if got := len(reader.cscaCertPool.All()); got == 0 {
		t.Fatal("expected CSCA certificates from signed Master List")
	}
}
