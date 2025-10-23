package bgw

import (
	"bytes"
	"encoding/gob"
	"errors"
	"math"
	"math/big"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

type Params struct {
	A int
	B int
	N int
}

func GetParams(n int) (*Params, error) {
	if n <= 0 {
		return nil, errors.New("n must be greater than 0")
	}
	B := int(math.Sqrt(float64(n)))
	A := (n + B - 1) / B
	N := A * B
	return &Params{A: A, B: B, N: N}, nil
}

// PublicKey contains generator g, 2B elements g_i, and A elements v_i
type PublicKey struct {
	Params *Params
	G1Gen  *bls12381.G1Affine
	G2Gen  *bls12381.G2Affine
	// g_i: 2B elements
	G1i []*bls12381.G1Affine
	G2i []*bls12381.G2Affine // g_i: 2B elements
	Vi  []*bls12381.G1Affine // v_i: A elements
}

type BGWSystem struct {
	PK *PublicKey
	Di []*bls12381.G1Affine // d_i: private key for each user
}

// KeyPair is the encapsulated key and its header
type KeyPair struct {
	Hdr *BGWHeader   // Header for the key
	K   *bls12381.GT // shared key
}

type BGWHeader struct {
	HDR0 *bls12381.G2Affine
	HDR  []*bls12381.G1Affine // header: A+1 elements
}

func init() {
	gob.Register(&Params{})
	gob.Register(&PublicKey{})
	gob.Register(&BGWSystem{})
	gob.Register(&KeyPair{})
	gob.Register(&BGWHeader{})
	gob.Register(&bls12381.G1Affine{})
	gob.Register(&bls12381.G2Affine{})
	gob.Register(&bls12381.GT{})
}

func (p *Params) HdrBytesLen() int {
	// HDR0 + A elements
	return bls12381.SizeOfG2AffineCompressed + p.A*bls12381.SizeOfG1AffineCompressed
}

func (hdr *BGWHeader) Bytes() []byte {
	var buf bytes.Buffer
	hdr0Bytes := hdr.HDR0.Bytes()
	buf.Write(hdr0Bytes[:])
	for _, elem := range hdr.HDR {
		elemBytes := elem.Bytes()
		buf.Write(elemBytes[:])
	}
	return buf.Bytes()
}

func (hdr *BGWHeader) SetBytes(data []byte) error {
	if len(data) < bls12381.SizeOfG2AffineCompressed {
		return errors.New("data too short for BGWHeader")
	}
	hdr.HDR0 = new(bls12381.G2Affine)
	hdr.HDR0.SetBytes(data[:bls12381.SizeOfG2AffineCompressed])
	data = data[bls12381.SizeOfG2AffineCompressed:]

	hdr.HDR = make([]*bls12381.G1Affine, len(data)/(bls12381.SizeOfG1AffineCompressed))
	for i := range hdr.HDR {
		hdr.HDR[i] = new(bls12381.G1Affine)
		if _, err := hdr.HDR[i].SetBytes(data[i*bls12381.SizeOfG1AffineCompressed : (i+1)*bls12381.SizeOfG1AffineCompressed]); err != nil {
			return err
		}
	}
	return nil
}

func (sys *BGWSystem) Setup(n int) error {
	// Initialize public key
	var err error
	sys.PK = &PublicKey{}
	sys.PK.Params, err = GetParams(n)
	if err != nil {
		return err
	}
	A := sys.PK.Params.A
	B := sys.PK.Params.B
	N := sys.PK.Params.N
	// Initialize generator g
	g := RandOnG1()
	sys.PK.G1Gen = &g
	gg, err := bls12381.RandomOnG2()
	if err != nil {
		return err
	}
	sys.PK.G2Gen = &gg

	//rand alpha Zn
	alpha := RandFrBigInt()
	alphaFr := fr.Element{}
	alphaFr.SetBigInt(alpha)
	// Initialize g_is

	sys.PK.G1i = make([]*bls12381.G1Affine, 2*B)
	sys.PK.G2i = make([]*bls12381.G2Affine, B)

	exp := fr.Element{}
	exp.SetBigInt(alpha)
	sys.PK.G1i[0] = new(bls12381.G1Affine)
	sys.PK.G1i[0].ScalarMultiplication(sys.PK.G1Gen, exp.BigInt(new(big.Int)))
	sys.PK.G2i[0] = new(bls12381.G2Affine)
	sys.PK.G2i[0].ScalarMultiplication(sys.PK.G2Gen, exp.BigInt(new(big.Int)))
	for i := 1; i < 2*B; i++ {
		sys.PK.G1i[i] = new(bls12381.G1Affine)
		sys.PK.G1i[i].ScalarMultiplication(sys.PK.G1i[i-1], exp.BigInt(new(big.Int)))
		if i < B {
			sys.PK.G2i[i] = new(bls12381.G2Affine)
			sys.PK.G2i[i].ScalarMultiplication(sys.PK.G2i[i-1], exp.BigInt(new(big.Int)))
		}
	}

	// random gamma_i and v_i
	gamma_i := make([]*big.Int, A)
	sys.PK.Vi = make([]*bls12381.G1Affine, A)
	for i := 0; i < A; i++ {
		gamma_i[i] = RandFrBigInt()

		// v_i = g^(gamma_i)
		sys.PK.Vi[i] = new(bls12381.G1Affine)
		sys.PK.Vi[i].ScalarMultiplication(sys.PK.G1Gen, gamma_i[i])
	}

	// private keys
	sys.Di = make([]*bls12381.G1Affine, N)
	for i := 0; i < N; i++ {
		a := int(i / B) // a = i/B
		b := i % B
		// d_i = g_i^(gamma_a) * v_a^(i mod B)
		sys.Di[i] = new(bls12381.G1Affine)
		sys.Di[i].ScalarMultiplication(sys.PK.G1i[b], gamma_i[a])
	}

	return nil
}

func (key *KeyPair) GetEncryptionKey(S []int, sys *BGWSystem) error {
	B := sys.PK.Params.B
	A := sys.PK.Params.A
	N := sys.PK.Params.N
	// Initialize the header
	key.Hdr = &BGWHeader{
		HDR: make([]*bls12381.G1Affine, A),
	}

	//random t
	t := RandFrBigInt()
	// Compute K = e(g_B, g_0)^t
	gtkey, _ := bls12381.Pair(
		[]bls12381.G1Affine{*sys.PK.G1i[B-1]},
		[]bls12381.G2Affine{*sys.PK.G2i[0]},
	)
	// Compute K = (e(g_B, g_0))^t
	key.K = new(bls12381.GT)
	key.K.Exp(gtkey, t)
	// Compute the header
	key.Hdr.HDR0 = &bls12381.G2Affine{}
	key.Hdr.HDR0.ScalarMultiplication(sys.PK.G2Gen, t)

	for i := 0; i < A; i++ {
		key.Hdr.HDR[i] = new(bls12381.G1Affine)
		key.Hdr.HDR[i].Set(sys.PK.Vi[i])
	}

	// subsets
	numRecip := len(S)
	var line, pos int
	for i := 0; i < numRecip; i++ {
		if (S[i] < 0) || (S[i] >= N) {
			return errors.New("invalid recipient index")
		}

		line = int(S[i] / B) // line = S[i]/B
		pos = S[i] % B
		key.Hdr.HDR[line].Add(key.Hdr.HDR[line], sys.PK.G1i[B-1-pos])
	}

	// pow with t
	for i := 1; i < A+1; i++ {
		key.Hdr.HDR[i-1].ScalarMultiplication(key.Hdr.HDR[i-1], t)
	}

	return nil
}

// void get_decryption_key(element_t K, bkem_global_params_t gps, int *S, int num_recip, int index,
//
//	element_t d_i, element_t *HDR, pubkey_t PK)
func GetDecryptionKey(S []int, n int, index int,
	d_i *bls12381.G1Affine, HDR *BGWHeader, pk *PublicKey) (*bls12381.GT, error) {
	B := pk.Params.B
	N := pk.Params.N
	a := int(index / B) // a = index/B
	b := index % B
	var nom, denom bls12381.GT
	nom, _ = bls12381.Pair(
		[]bls12381.G1Affine{*HDR.HDR[a]},

		[]bls12381.G2Affine{*pk.G2i[b]},
	)

	temp := &bls12381.G1Affine{}
	temp.Set(d_i)

	var i, line, pos, kpos int
	for i = 0; i < len(S); i++ {
		if (S[i] < 0) || (S[i] >= N) {
			return nil, errors.New("invalid recipient index")
		}

		line = int(S[i] / B) // line = S[i]/B
		pos = S[i] % B

		if line == a && pos != b {
			// kpos = S[i] % B
			kpos = B - pos + b
			temp.Add(temp, pk.G1i[kpos])
		}
	}
	denom, _ = bls12381.Pair(
		[]bls12381.G1Affine{*temp},
		[]bls12381.G2Affine{*HDR.HDR0},
	)

	K := new(bls12381.GT)
	K.Div(&nom, &denom)

	return K, nil
}

func RandOnG1() bls12381.G1Affine {
	var g bls12381.G1Affine
	_, _, g1Aff, _ := bls12381.Generators()
	frrand := fr.Element{}
	frrand.SetRandom()
	var frBig big.Int
	frrand.BigInt(&frBig)
	g.ScalarMultiplication(&g1Aff, &frBig)
	return g
}

func RandFrBigInt() *big.Int {
	var frBig big.Int
	frRand := fr.Element{}
	frRand.SetRandom()
	frRand.BigInt(&frBig)
	return &frBig
}
