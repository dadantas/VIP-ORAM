package utils

import (
	"encoding/gob"
	"math/big"
	"runtime"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

type PathBlock struct {
	Metadata mycrypto.ElGamalCiphertext
	Inner    *access.InnerBlock
}

func Init() {
	gob.Register(PathBlock{})
	gob.Register(access.InnerBlock{})
	gob.Register(twistededwards.PointAffine{})
}

func (b *PathBlock) ToCircuit(zd, zh, zf []*big.Int) (block mycircuits.PathORAMBlock, hashed mycircuits.ElgamalCiphertext) {
	rrhc, rdhc, rfhc := b.HomomorphicHashes(zd, zh, zf)
	block = mycircuits.PathORAMBlock{
		Metadata:    b.Metadata.ToCircuit(),
		WriteHeader: b.Inner.WriteHeader[0].ToCircuit(),
		ACHeader:    rrhc.ToCircuit(),
		Data:        rdhc.ToCircuit(),
	}
	hashed = rfhc.ToCircuit()
	return
}

func PointToCircuitPoint(p *twistededwards.PointAffine) tedwards.Point {
	return tedwards.Point{
		X: p.X,
		Y: p.Y,
	}
}

// HomomorphicHashes computes homomorphic hashes for the ReadHeader, Data,
func (b *PathBlock) HomomorphicHashes(zd, zh, zf []*big.Int) (headerHash, dataHash, fullHash mycrypto.ElGamalCiphertext) {

	headerHash, dataHash = b.Inner.HomomorphicHashes(zd, zh)
	fullHash = mycrypto.HomoHash([]mycrypto.ElGamalCiphertext{b.Metadata, headerHash, dataHash}, zf)

	return headerHash, dataHash, fullHash
}

func (b *PathBlock) RerandBlock(Y *twistededwards.PointAffine) *PathBlock {
	newBlock := &PathBlock{
		Metadata: *mycrypto.ElgamalRerand(&b.Metadata, Y, utils.RandScalar()),
		Inner:    b.Inner.RerandBlock(Y),
	}

	return newBlock
}

func GetBlockMetadata(leaf, addr int, Y *twistededwards.PointAffine) *mycrypto.ElGamalCiphertext {
	M := mycrypto.MapToCurve(GetMetadataBytes(leaf, addr))[0]
	r := utils.RandScalar()
	enc := mycrypto.ElgamalEncrypt(&M, Y, r)
	return enc
}

func GetDummyPathBlock(treeHeight, len, hdrlen int, Y *twistededwards.PointAffine) *PathBlock {

	zeroPoint := twistededwards.PointAffine{}
	zeroPoint.Y = fr.One() // Set Y coordinate to 1 for the zero point
	newBlock := &PathBlock{}
	r := utils.RandScalar()
	newBlock.Metadata = *mycrypto.ElgamalEncrypt(&zeroPoint, Y, r) // Encrypt the zero point as metadata
	lp := mycrypto.CountPoints(len)

	newBlock.Inner = &access.InnerBlock{}
	newBlock.Inner.Data = make([]mycrypto.ElGamalCiphertext, lp)
	for j := range lp {
		r := utils.RandScalar()
		newBlock.Inner.Data[j] = *mycrypto.ElgamalEncrypt(&zeroPoint, Y, r) // Encrypt the zero point for each data entry
	}
	newBlock.Inner.ReadHeader = make([]mycrypto.ElGamalCiphertext, hdrlen)
	for j := range hdrlen {
		r := utils.RandScalar()
		newBlock.Inner.ReadHeader[j] = *mycrypto.ElgamalEncrypt(&zeroPoint, Y, r) // Encrypt the zero point for each header entry
	}

	return newBlock
}

type Simulation struct {
	DbSize     int
	BlockSize  int
	BucketSize int
	TreeHeight int
	NumBlocks  int
	PathLeaf   int

	WorkingLeaf int //leaf for the path ORAM

	//client
	MaxClients  int //maximum number of clients
	IdToken     []byte
	Identifiers [][]byte
	Client      int
	X           big.Int                    //client secret key
	Y           twistededwards.PointAffine //client public key

	PositionMap []mycrypto.ElGamalCiphertext //position map for the blocks
	ReadPath    []PathBlock                  // Path||stash
	WritePath   []PathBlock
	Perm        []int //permutation done by the client
	WriteIndex  int   //index of the block to write

	//server
	WriteAccessRoots []byte

	N int //number of blocks this simulation will work with path + stash or height*2
}

func (sim *Simulation) PathsToCircuit(assignment *mycircuits.ValidPathEvict) {
	tr := sim.ReadPath[0].Inner.BuildFiatTranscript()
	for i := range sim.ReadPath {
		sim.ReadPath[i].Inner.ContributeToTranscript(tr)
	}
	zd, zh, zf := sim.ReadPath[0].Inner.GetFiatArrays(tr)

	for i := range sim.N {
		//homomorphic hash
		rrhc, rdhc, rfhc := sim.ReadPath[i].HomomorphicHashes(zd, zh, zf)
		wrhc, wdhc, wfhc := sim.WritePath[i].HomomorphicHashes(zd, zh, zf)
		assignment.C[i] = mycircuits.PathORAMBlock{
			WriteHeader: sim.ReadPath[i].Inner.WriteHeader[0].ToCircuit(),
			ACHeader:    rrhc.ToCircuit(),
			Metadata:    sim.ReadPath[i].Metadata.ToCircuit(),
			Data:        rdhc.ToCircuit(),
		}
		assignment.D[i] = mycircuits.PathORAMBlock{
			ACHeader:    wrhc.ToCircuit(),
			WriteHeader: sim.WritePath[i].Inner.WriteHeader[0].ToCircuit(),
			Metadata:    sim.WritePath[i].Metadata.ToCircuit(),
			Data:        wdhc.ToCircuit(),
		}
		assignment.HC[i] = rfhc.ToCircuit()
		assignment.HD[i] = wfhc.ToCircuit()

		assignment.P[i] = sim.Perm[i]
	}
}

func FromMetadataCiphertext(block *PathBlock, pr *big.Int) (int, int) {
	dec := mycrypto.ElgamalDecrypt(&block.Metadata, pr)
	og := mycrypto.MapFromCurve([]twistededwards.PointAffine{*dec}, 3*8)
	zeroPoint := twistededwards.PointAffine{}
	zeroPoint.Y = fr.One()
	leaf := -1
	bAddr := -1
	if !dec.Equal(&zeroPoint) { //not a dummy block
		leaf, bAddr = FromMetadataBytes(og)
	}

	return leaf, bAddr
}

func ApplyPermutation(c []PathBlock, perm []int, Y *twistededwards.PointAffine) []PathBlock {
	d := utils.ParallelMap(c, func(b PathBlock, i int) PathBlock {
		block := c[perm[i]] // Get the block to be c based on the permutation
		// Rerandomize everything
		r2 := utils.RandScalar()
		newBlock := PathBlock{
			Metadata: *mycrypto.ElgamalRerand(&block.Metadata, Y, r2),
			Inner:    block.Inner.RerandBlock(Y),
		}

		return newBlock
	}, runtime.NumCPU())

	return d
}
