package config

import (
	"bytes"
	"encoding/gob"
	"testing"

	"github.com/dadantas/go_proof/mycrypto/bgw"
)

func TestBroadcastConfig(t *testing.T) {
	// Initialize ORAMConfig
	n := 100

	sys := &bgw.BGWSystem{}
	err := sys.Setup(n)
	if err != nil {
		t.Fatalf("Failed to setup BGWSystem: %v", err)
	}

	readConfig := &PersonalConfig{
		PK: sys.PK,
		Di: sys.Di[0],
	}

	buf := new(bytes.Buffer)
	enc := gob.NewEncoder(buf)
	if err := enc.Encode(readConfig); err != nil {
		t.Fatalf("Failed to encode ReadBroadcastConfig: %v", err)
	}
	dec := gob.NewDecoder(buf)
	decodedConfig := &PersonalConfig{}
	if err := dec.Decode(&decodedConfig); err != nil {
		t.Fatalf("Failed to decode ReadBroadcastConfig: %v", err)
	}
	if decodedConfig.PK.Params.N != n {
		t.Errorf("Expected N to be %d, got %d", n, decodedConfig.PK.Params.N)
	}

}
