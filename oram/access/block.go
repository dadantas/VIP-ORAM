package access

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"runtime"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	fiatshamir "github.com/consensys/gnark-crypto/fiat-shamir"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/utils"
)

type InnerBlock struct {
	WriteHeader []mycrypto.ElGamalCiphertext // Clients who can write to this block
	ReadHeader  []mycrypto.ElGamalCiphertext // Broadcast encryption header
	Data        []mycrypto.ElGamalCiphertext
}

func (b *InnerBlock) HomomorphicHashes(zd, zh []*big.Int) (headerHash, dataHash mycrypto.ElGamalCiphertext) {

	headerHash = mycrypto.HomoHash(append(b.ReadHeader, b.WriteHeader...), zh)
	dataHash = mycrypto.HomoHash(b.Data, zd)

	return headerHash, dataHash
}

func (b *InnerBlock) RerandBlock(Y *twistededwards.PointAffine) *InnerBlock {
	newBlock := &InnerBlock{}

	newBlock.WriteHeader = utils.ParallelMap(b.WriteHeader, func(c mycrypto.ElGamalCiphertext, _ int) mycrypto.ElGamalCiphertext {
		return *mycrypto.ElgamalRerand(&c, Y, utils.RandScalar())
	}, runtime.NumCPU())

	newBlock.ReadHeader = utils.ParallelMap(b.ReadHeader, func(c mycrypto.ElGamalCiphertext, _ int) mycrypto.ElGamalCiphertext {
		return *mycrypto.ElgamalRerand(&c, Y, utils.RandScalar())
	}, runtime.NumCPU())

	newBlock.Data = utils.ParallelMap(b.Data, func(c mycrypto.ElGamalCiphertext, _ int) mycrypto.ElGamalCiphertext {
		return *mycrypto.ElgamalRerand(&c, Y, utils.RandScalar())
	}, runtime.NumCPU())

	return newBlock
}

func (b *InnerBlock) BuildFiatTranscript() *fiatshamir.Transcript {
	dataCount := len(b.Data)
	rCount := len(b.ReadHeader)
	wCount := len(b.WriteHeader)

	dataChals := makeChallengeIDs("chal/data_", dataCount+2)
	acChals := makeChallengeIDs("chal/ac_", rCount+wCount+2)
	fullChals := makeChallengeIDs("chal/full_", 3+2)

	challengesId := append(append([]string{}, dataChals...), append(acChals, fullChals...)...)
	// ---- 2) Create transcript and bind inputs (inputs/messages use "bind/*") ----
	shaHash := sha256.New()
	tr := fiatshamir.NewTranscript(shaHash, challengesId...)

	return tr
}

func (b *InnerBlock) GetFiatArrays(tr *fiatshamir.Transcript) (data, ac, full []*big.Int) {
	data = RandBigsFromTranscript(tr, len(b.Data)+2, "chal/data_")
	ac = RandBigsFromTranscript(tr, len(b.ReadHeader)+len(b.WriteHeader)+2, "chal/ac_")
	full = RandBigsFromTranscript(tr, 3+2, "chal/full_")
	return data, ac, full
}

func (b *InnerBlock) ContributeToTranscript(tr *fiatshamir.Transcript) {
	for i, c := range b.Data {
		tr.Bind(fmt.Sprintf("chal/data_%d", i), c.Bytes())
	}
	for i, c := range b.ReadHeader {
		tr.Bind(fmt.Sprintf("chal/ac_%d", i), c.Bytes())
	}
	for i, c := range b.WriteHeader {
		tr.Bind(fmt.Sprintf("chal/ac_%d", len(b.ReadHeader)+i), c.Bytes())
	}
}
