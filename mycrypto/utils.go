package mycrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/gob"
	"io"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	"github.com/dadantas/go_proof/mycrypto/bgw"
)

func Init() {
	gob.Register(twistededwards.PointAffine{})
	gob.Register(ElGamalCiphertext{})
}

func AESCtrEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}

	stream := cipher.NewCTR(block, iv)

	ciphertext := make([]byte, len(plaintext))
	stream.XORKeyStream(ciphertext, plaintext)

	ciphertext = append(iv, ciphertext...)

	return ciphertext, nil
}

func AESCtrDecrypt(key, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < aes.BlockSize {
		return nil, io.ErrUnexpectedEOF
	}
	iv := ciphertext[:aes.BlockSize]
	ciphertext = ciphertext[aes.BlockSize:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	stream := cipher.NewCTR(block, iv)

	plaintext := make([]byte, len(ciphertext))
	stream.XORKeyStream(plaintext, ciphertext)

	return plaintext, nil
}

func AESGCMEncrypt(key, plaintext []byte, tag string) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := aesgcm.Seal(nonce, nonce, plaintext, []byte(tag))

	return ciphertext, nil
}

func AESGCMDecrypt(key, ciphertext []byte, tag string) ([]byte, error) {
	if len(ciphertext) < aes.BlockSize {
		return nil, io.ErrUnexpectedEOF
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := aesgcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, io.ErrUnexpectedEOF
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, []byte(tag))
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

func BGWEnc(data []byte, subset []int, sys *bgw.BGWSystem) ([]byte, error) {
	keypair := &bgw.KeyPair{}
	err := keypair.GetEncryptionKey(subset, sys)
	if err != nil {
		return nil, err
	}
	kBytes := keypair.K.Bytes()
	key := sha256.Sum256(kBytes[:])
	encData, err := AESCtrEncrypt(key[:], data)
	if err != nil {
		return nil, err
	}
	hdr := keypair.Hdr.Bytes()
	return append(hdr, encData...), nil
}

func BGWDec(data []byte, subset []int, i int, di *bls12381.G1Affine, pk *bgw.PublicKey) ([]byte, error) {
	bgwHdr := &bgw.BGWHeader{}
	if err := bgwHdr.SetBytes(data[:pk.Params.HdrBytesLen()]); err != nil {
		return nil, err
	}
	offset := pk.Params.HdrBytesLen()

	key, err := bgw.GetDecryptionKey(subset, len(subset), i, di, bgwHdr, pk)
	if err != nil {
		return nil, err
	}
	kBytes := key.Bytes()
	subkey := sha256.Sum256(kBytes[:])

	blockBytes, err := AESCtrDecrypt(subkey[:], data[offset:])
	if err != nil {
		return nil, err
	}

	return blockBytes, nil
}

func HashSignature(sig []byte) []byte {
	hasher := mimc.NewMiMC()
	s := sig[32:]
	p := twistededwards.PointAffine{}
	p.SetBytes(sig[:32])
	pX := p.X.Bytes()
	pY := p.Y.Bytes()
	hasher.Write(pX[:])
	hasher.Write(pY[:])
	hasher.Write(s[:])

	return hasher.Sum(nil)
}
