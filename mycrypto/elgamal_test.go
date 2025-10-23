package mycrypto

import (
	"crypto/rand"
	"testing"
)

func Test_MapToCurve(t *testing.T) {
	msg := make([]byte, 40)
	rand.Read(msg)
	points := MapToCurve(msg)
	if len(points) == 0 {
		t.Fatal("Mapping to curve failed")
	}

	decoded := MapFromCurve(points, 40)
	if string(decoded) != string(msg) {
		t.Fatalf("Expected %s but got %s", msg, decoded)
	}
}

func Test_ElGamal(t *testing.T) {
	msg := make([]byte, 4096)
	rand.Read(msg)
	x, Y := GenKeyPair()
	enc := FullElGamalEnc(msg, Y)
	dec, err := FullElGamalDec(enc, x, len(msg))
	if err != nil {
		t.Fatal(err)
	}
	if string(dec) != string(msg) {
		t.Fatal("decrypted message does not match original")
	}
}
