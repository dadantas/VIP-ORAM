package access

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	fiatshamir "github.com/consensys/gnark-crypto/fiat-shamir"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/utils"
)

func RandBigsFromTranscript(transcript *fiatshamir.Transcript, n int, pre string) []*big.Int {
	z := make([]*big.Int, n)

	for i := 0; i < n; i++ {
		z[i] = new(big.Int)
		bytes, err := transcript.ComputeChallenge(fmt.Sprintf("%s%d", pre, i))
		if err != nil {
			fmt.Printf("Error computing challenge %s: %v\n", fmt.Sprintf("%s%d", pre, i), err)
			panic(err)
		}
		z[i].SetBytes(bytes)
	}
	return z
}

func makeChallengeIDs(prefix string, n int) []string {
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = fmt.Sprintf("%s%d", prefix, i)
	}
	return out
}

func RecoverSubset(fhdr []mycrypto.ElGamalCiphertext, size int, k []byte, x *big.Int) (subset []int, hdr []mycrypto.ElGamalCiphertext) {
	// Extract the subset from the read header
	l := (size + 7) / 8

	dec, _ := mycrypto.UnwrapCiphertext(fhdr, l, x, k)
	boolmap := utils.BitmapToBool(dec)
	subset = make([]int, 0)
	for i, b := range boolmap {
		if b {
			subset = append(subset, i)
		}
	}
	if k != nil {
		l += 16
	}
	return subset, fhdr[mycrypto.CountPoints(l):] // Return the subset and the remaining header
}

func EncryptSubset(bitmap []byte, k []byte, Y *twistededwards.PointAffine) []mycrypto.ElGamalCiphertext {
	// Create a read header with the subset
	var enc []mycrypto.ElGamalCiphertext
	if k != nil {
		enc, _ = mycrypto.WrapCiphertext(bitmap, k, Y)

	} else {
		M := mycrypto.MapToCurve(bitmap)
		enc = make([]mycrypto.ElGamalCiphertext, len(M))
		for j := range enc {
			r := utils.RandScalar()
			enc[j] = *mycrypto.ElgamalEncrypt(&M[j], Y, r)
		}
	}

	return enc
}
