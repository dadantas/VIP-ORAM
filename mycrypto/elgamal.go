package mycrypto

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"math/rand"
	"runtime"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/dadantas/go_proof/mycrypto/bgw"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

type ElGamalCiphertext struct {
	C [2]twistededwards.PointAffine
}

func (c *ElGamalCiphertext) FromPoints(c1 *twistededwards.PointAffine, c2 *twistededwards.PointAffine) {
	c.C[0] = *c1
	c.C[1] = *c2
}

func (c *ElGamalCiphertext) ToCircuit() mycircuits.ElgamalCiphertext {
	return mycircuits.ElgamalCiphertext{
		C: [2]tedwards.Point{
			{
				X: c.C[0].X,
				Y: c.C[0].Y,
			},
			{
				X: c.C[1].X,
				Y: c.C[1].Y,
			},
		},
	}
}

func (c *ElGamalCiphertext) Bytes() []byte {
	c1Bytes := c.C[0].Bytes()
	c2Bytes := c.C[1].Bytes()
	res := make([]byte, len(c1Bytes)+len(c2Bytes))
	copy(res[:len(c1Bytes)], c1Bytes[:])
	copy(res[len(c1Bytes):], c2Bytes[:])
	return res
}

func ElgamalEncrypt(M *twistededwards.PointAffine, Y *twistededwards.PointAffine, r *big.Int) *ElGamalCiphertext {
	curve := twistededwards.GetEdwardsCurve()

	C1 := new(twistededwards.PointAffine)
	C1.ScalarMultiplication(&curve.Base, r)

	rG := new(twistededwards.PointAffine)
	rG.ScalarMultiplication(Y, r)

	C2 := new(twistededwards.PointAffine)
	C2.Add(rG, M)

	res := &ElGamalCiphertext{}
	res.FromPoints(C1, C2)
	return res
}

func ElgamalDecrypt(c *ElGamalCiphertext, x *big.Int) *twistededwards.PointAffine {
	xC1 := new(twistededwards.PointAffine)
	xC1.ScalarMultiplication(&c.C[0], x)

	negXc1 := new(twistededwards.PointAffine)
	negXc1.Neg(xC1)

	M := new(twistededwards.PointAffine)
	M.Add(&c.C[1], negXc1)
	return M
}

func ElgamalRerand(c *ElGamalCiphertext, Y *twistededwards.PointAffine, r *big.Int) *ElGamalCiphertext {
	curve := twistededwards.GetEdwardsCurve()
	rG := new(twistededwards.PointAffine)
	rG.ScalarMultiplication(&curve.Base, r)

	C1 := new(twistededwards.PointAffine)
	C1.Add(&c.C[0], rG)

	rY := new(twistededwards.PointAffine)

	rY.ScalarMultiplication(Y, r)
	C2 := new(twistededwards.PointAffine)
	C2.Add(&c.C[1], rY)

	res := &ElGamalCiphertext{}
	res.FromPoints(C1, C2)
	return res
}

func HashToCurve(hash []byte) *twistededwards.PointAffine {
	curve := twistededwards.GetEdwardsCurve()

	x := new(fr.Element)
	x.SetBytes(hash)

	var xBig big.Int
	x.BigInt(&xBig)

	p := new(twistededwards.PointAffine)
	p.ScalarMultiplication(&curve.Base, &xBig)
	return p
}

func PrecomputeRerand(Y *twistededwards.PointAffine, rng *rand.Rand) (*twistededwards.PointAffine, *twistededwards.PointAffine) {
	curve := twistededwards.GetEdwardsCurve()
	r := utils.RandScalar()
	rG := new(twistededwards.PointAffine)
	rG.ScalarMultiplication(&curve.Base, r)

	rY := new(twistededwards.PointAffine)
	rY.ScalarMultiplication(Y, r)

	return rG, rY
}

func FastElgamalRerand(c *ElGamalCiphertext, rG *twistededwards.PointAffine, rY *twistededwards.PointAffine) *ElGamalCiphertext {
	C1 := new(twistededwards.PointAffine)
	C1.Add(&c.C[0], rG)

	C2 := new(twistededwards.PointAffine)
	C2.Add(&c.C[1], rY)

	res := &ElGamalCiphertext{}
	res.FromPoints(C1, C2)
	return res
}

// func GenRandomPoint() *twistededwards.PointAffine {
// 	curve := twistededwards.GetEdwardsCurve()
// 	for {
// 		x := fr.Element{}
// 		x.SetRandom()
// 		y := calcY(&x, &curve)
// 		if y == nil {
// 			continue
// 		}
// 		P := new(twistededwards.PointAffine)
// 		P.X.Set(&x)
// 		P.Y.Set(y)
// 		if !P.IsOnCurve() {
// 			continue
// 		} else {
// 			return P

// 		}
// 	}
// }

// // Single scalar multiplication version of ElgamalRerand
// // takes a random point P which in turn is actually P = rG
// // Then since we have the private key x, we can compute x*P = r*x*G = r*Y
// func FastElgamalRerand(c *ElGamalCiphertext, x *big.Int) *ElGamalCiphertext {
// 	P := GenRandomPoint()
// 	C1 := new(twistededwards.PointAffine)
// 	C1.Add(&c.C[0], P)

// 	rY := new(twistededwards.PointAffine)
// 	rY.ScalarMultiplication(P, x) // r*Y = r*x*G

// 	C2 := new(twistededwards.PointAffine)
// 	C2.Add(&c.C[1], rY)

// 	res := &ElGamalCiphertext{}
// 	res.FromPoints(C1, C2)
// 	return res
// }

func GenKeyPair() (*big.Int, *twistededwards.PointAffine) {
	curve := twistededwards.GetEdwardsCurve()
	x := utils.RandScalar()
	Y := new(twistededwards.PointAffine)

	Y.ScalarMultiplication(&curve.Base, x)
	return x, Y
}

func calcY(x *fr.Element, curve *twistededwards.CurveParams) *fr.Element {
	a := &curve.A
	d := &curve.D

	x2 := new(fr.Element).Square(x)
	one := new(fr.Element).SetOne()

	numerator := new(fr.Element).Mul(a, x2)
	numerator.Neg(numerator)
	numerator.Add(numerator, one)

	denominator := new(fr.Element).Mul(d, x2)
	denominator.Neg(denominator)
	denominator.Add(denominator, one)

	if denominator.IsZero() {
		return nil
	}

	denominatorInv := new(fr.Element).Inverse(denominator)
	y2 := new(fr.Element).Mul(numerator, denominatorInv)

	y := new(fr.Element).Sqrt(y2)
	return y // nil if no square root exists
}

const MAX_LEN = fr.Bytes - 2

func MapToCurve(m []byte) []twistededwards.PointAffine {
	curve := twistededwards.GetEdwardsCurve()

	l := (len(m) + MAX_LEN - 1) / MAX_LEN // ceiling division
	res := make([]twistededwards.PointAffine, l)
	for i := range l {
		for {
			r := utils.RandScalar()
			rPoint := new(twistededwards.PointAffine)
			rPoint.ScalarMultiplication(&curve.Base, r)
			//println("Testing", rPoint.X.String(), rPoint.Y.String())
			rXBytes := rPoint.X.Bytes()
			//change least significant bytes to m
			for j := range MAX_LEN {
				if i*MAX_LEN+j >= len(m) {
					break
				}
				rXBytes[len(rXBytes)-1-j] = m[i*MAX_LEN+j]
			}

			mP := new(twistededwards.PointAffine)
			mP.X.SetBytes(rXBytes[:])
			y := calcY(&mP.X, &curve)
			if y == nil {
				continue
			}
			mP.Y.Set(y)
			if mP.IsOnCurve() {
				res[i] = *mP
				break
			}
		}
	}
	return res
}

func MapFromCurve(m []twistededwards.PointAffine, length int) []byte {
	res := make([]byte, length)
	l := (length + MAX_LEN - 1) / MAX_LEN // ceiling division
	for i := range l {
		xBytes := m[i].X.Bytes()
		for j := 0; j < MAX_LEN; j++ {
			if i*MAX_LEN+j >= length {
				break
			}
			res[i*MAX_LEN+j] = xBytes[len(m[i].X.Bytes())-1-j]
		}
	}
	return res
}

func FullElGamalEnc(m []byte, Y *twistededwards.PointAffine) []ElGamalCiphertext {
	M := MapToCurve(m)
	enc := make([]ElGamalCiphertext, len(M))
	for j := range enc {
		r := utils.RandScalar()
		enc[j] = *ElgamalEncrypt(&M[j], Y, r)
	}
	return enc
}

func FullElGamalDec(c []ElGamalCiphertext, x *big.Int, dataSize int) ([]byte, error) {
	none := true
	decData := make([]twistededwards.PointAffine, len(c))
	for i := range decData {
		decData[i] = *ElgamalDecrypt(&c[i], x)
		if !decData[i].IsZero() {
			none = false
		}
	}
	if none {
		return make([]byte, dataSize), nil // if the ciphertext is empty, return an empty slice of the requested size
	}
	decDataBytes := MapFromCurve(decData, dataSize) //  for AES CTR nonce
	if len(decDataBytes) != dataSize {
		return nil, fmt.Errorf("decrypted data size mismatch: expected %d, got %d", dataSize, len(decDataBytes))
	}
	return decDataBytes, nil
}

// CountPoints returns the number of points needed to store l bytes
func CountPoints(l int) int {
	return (l + MAX_LEN - 1) / MAX_LEN // ceiling division
}

// Homomorphic Hash per "https://eprint.iacr.org/2017/329"
func HomoHash(c []ElGamalCiphertext, z []*big.Int) ElGamalCiphertext {
	if len(z) < len(c)+2 {
		panic(fmt.Sprintf("HomoHash: z must have at least %d elements, got %d", len(c)+2, len(z)))
	}
	curve := twistededwards.GetEdwardsCurve()

	// e = (G * z[1], G * z[0] + G * z[1])
	eC1 := new(twistededwards.PointAffine)
	eC1.ScalarMultiplication(&curve.Base, z[1])

	eC2 := new(twistededwards.PointAffine)
	tmp := new(twistededwards.PointAffine)
	tmp.ScalarMultiplication(&curve.Base, z[0])
	eC2.ScalarMultiplication(&curve.Base, z[1])
	eC2.Add(eC2, tmp)

	// sum = (sumC1, sumC2)
	sumC1 := new(twistededwards.PointAffine)
	sumC1.Y.SetOne()
	sumC2 := new(twistededwards.PointAffine)
	sumC2.Y.SetOne()

	//scalar muls
	tmpArr := utils.ParallelMap(c, func(c ElGamalCiphertext, i int) ElGamalCiphertext {
		tmpC1 := new(twistededwards.PointAffine)
		tmpC1.ScalarMultiplication(&c.C[0], z[i+2])
		tmpC2 := new(twistededwards.PointAffine)
		tmpC2.ScalarMultiplication(&c.C[1], z[i+2])
		res := &ElGamalCiphertext{}
		res.FromPoints(tmpC1, tmpC2)
		return *res
	}, runtime.NumCPU())

	sum := utils.ParallelReduce(tmpArr, func(a, b ElGamalCiphertext) ElGamalCiphertext {
		tmpC1 := new(twistededwards.PointAffine)
		tmpC1.Add(&a.C[0], &b.C[0])
		tmpC2 := new(twistededwards.PointAffine)
		tmpC2.Add(&a.C[1], &b.C[1])

		res := &ElGamalCiphertext{}
		res.FromPoints(tmpC1, tmpC2)
		return *res
	})

	resC1 := new(twistededwards.PointAffine)
	resC1.Add(&sum.C[0], eC1)
	resC2 := new(twistededwards.PointAffine)
	resC2.Add(&sum.C[1], eC2)

	res := &ElGamalCiphertext{}
	res.FromPoints(resC1, resC2)
	return *res
}

// recover k from a bkem hdr
// aesdec(elgamaldec(c))
func UnwrapBroadCastedCiphertext(hdr []ElGamalCiphertext, S []int, c []ElGamalCiphertext, dataSize int, x *big.Int, index int,
	d_i *bls12381.G1Affine, pk *bgw.PublicKey) ([]byte, []byte, error) {

	//first recover header
	decHdr, err := FullElGamalDec(hdr, x, pk.Params.HdrBytesLen())
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decrypt header: %w", err)
	}

	// recover hdr elements
	bgwHdr := &bgw.BGWHeader{}
	if err := bgwHdr.SetBytes(decHdr); err != nil {
		return nil, nil, fmt.Errorf("failed to set BGW header bytes: %w", err)
	}
	// recover k
	k, err := bgw.GetDecryptionKey(S, len(S), index, d_i, bgwHdr, pk)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get decryption key: %w", err)
	}
	kBytes := k.Bytes()
	key := sha256.Sum256(kBytes[:])
	dec, err := UnwrapCiphertext(c, dataSize, x, key[:])
	return key[:], dec, err
}

func WrapBroadcastCiphertext(hdr []ElGamalCiphertext, S []int, data []byte, x *big.Int, index int,
	d_i *bls12381.G1Affine, pk *bgw.PublicKey) ([]ElGamalCiphertext, error) {

	//first recover header
	decHdr, err := FullElGamalDec(hdr, x, pk.Params.HdrBytesLen())
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt header: %w", err)
	}

	// recover hdr elements
	bgwHdr := &bgw.BGWHeader{}
	if err := bgwHdr.SetBytes(decHdr); err != nil {
		return nil, fmt.Errorf("failed to set BGW header bytes: %w", err)
	}
	// recover k
	k, err := bgw.GetDecryptionKey(S, len(S), index, d_i, bgwHdr, pk)
	if err != nil {
		return nil, fmt.Errorf("failed to get decryption key: %w", err)
	}

	// aes decrypt
	kBytes := k.Bytes()
	key := sha256.Sum256(kBytes[:])
	Y := new(twistededwards.PointAffine)
	Base := twistededwards.GetEdwardsCurve().Base
	Y.ScalarMultiplication(&Base, x)

	return WrapCiphertext(data, key[:], Y)
}

func WrapCiphertext(data, key []byte, Y *twistededwards.PointAffine) ([]ElGamalCiphertext, error) {
	enc := data
	var err error
	if key != nil {
		enc, err = AESCtrEncrypt(key[:], data)
		if err != nil {
			return nil, fmt.Errorf("failed to encrypt AES: %w", err)
		}
	}
	elenc := FullElGamalEnc(enc, Y)
	return elenc, nil
}

func UnwrapCiphertext(c []ElGamalCiphertext, dataSize int, x *big.Int, key []byte) ([]byte, error) {
	if key != nil {
		dataSize += 16
	}
	decDataBytes, err := FullElGamalDec(c, x, dataSize)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt ciphertext: %w", err)
	}

	res, err := AESCtrDecrypt(key[:], decDataBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt AES: %w", err)
	}
	return res, nil
}
