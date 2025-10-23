package mycrypto

import (
	"bytes"
	"fmt"
	"testing"

	"crypto/sha256"

	fiatshamir "github.com/consensys/gnark-crypto/fiat-shamir"
)

func TestAESCtr(t *testing.T) {
	key := []byte("0123456789abcdef") // 16 bytes key for AES-128
	plaintext := []byte("Hah")

	ciphertext, err := AESCtrEncrypt(key, plaintext)
	if err != nil {
		t.Fatalf("AESCtrEncrypt failed: %v", err)
	}
	decrypted, err := AESCtrDecrypt(key, ciphertext)
	if err != nil {
		t.Fatalf("AESCtrDecrypt failed: %v", err)
	}
	if !bytes.Equal(plaintext, decrypted) {
		t.Errorf("Decrypted text does not match original: got %s, want %s", decrypted, plaintext)
	}
	t.Logf("Ciphertext: %x", ciphertext)
	t.Logf("Decrypted text: %s", decrypted)
}

func TestWrap(t *testing.T) {
	key := []byte("0123456789abcdef") // 16 bytes key for AES-128
	data := []byte("Hah")

	x, Y := GenKeyPair()

	enc, err := WrapCiphertext(data, key, Y)
	if err != nil {
		t.Fatalf("WrapCiphertext failed: %v", err)
	}
	t.Logf("Wrapped ciphertext: %x", enc)
	dec, err := UnwrapCiphertext(enc, len(data), x, key)
	if err != nil {
		t.Fatalf("UnwrapCiphertext failed: %v", err)
	}
	if !bytes.Equal(data, dec) {
		t.Errorf("Unwrapped data does not match original: got %s, want %s", dec, data)
	}
	t.Logf("Unwrapped data: %s", dec)

}

func TestFiatShamir(t *testing.T) {
	inputs := [][]byte{
		[]byte("input1"),
		[]byte("input2"),
		[]byte("input3"),
	}

	shaHash := sha256.New()
	fiat := fiatshamir.WithHash(shaHash, inputs...)
	fmt.Printf("fiat sum: %x\n", fiat.Hash.Sum(nil))

	shaHash.Reset()
	// transcript
	fiatTranscript := fiatshamir.NewTranscript(shaHash, "chal1", "chal2")

	cha1, err := fiatTranscript.ComputeChallenge("chal1")
	if err != nil {
		t.Error(err)
	}
	fmt.Printf("cha: %x\n", cha1)
	cha2, err := fiatTranscript.ComputeChallenge("chal2")
	if err != nil {
		t.Error(err)
	}
	fmt.Printf("cha: %x\n", cha2)
}
