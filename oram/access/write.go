package access

import (
	"hash"
	"math"
	"runtime"

	"github.com/consensys/gnark-crypto/accumulator/merkletree"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	parallelmerkletree "github.com/dadantas/go_proof/utils/parallel_merkletree"
)

func GetWriteAccessProof(writeList []bool, len, index int, numWorkers *int) ([]byte, [][]byte) {
	var root []byte
	var path [][]byte
	blockSize := 128
	blockByteSize := blockSize / 8
	numBlocks := int(math.Ceil(float64(len) / float64(blockSize)))

	blocks := make([][]byte, numBlocks)

	for i := 0; i < numBlocks; i++ {
		buf := make([]byte, blockByteSize)

		for j := 0; j < blockByteSize; j++ {
			for k := 0; k < 8; k++ {
				bitIndex := i*blockSize + j*8 + k
				if bitIndex >= len {
					break // avoid out-of-bounds access
				}

				if writeList[bitIndex] {
					buf[j] |= 1 << (7 - k)
				}
			}
		}

		blocks[i] = buf
	}

	if numWorkers != nil && *numWorkers > 0 {

		root, path = parallelmerkletree.BuildTreeWithProof(func() hash.Hash {
			return mimc.NewMiMC()
		}, blocks, index/128, runtime.NumCPU())
	} else {
		mimc := mimc.NewMiMC()
		tree := merkletree.New(mimc)
		tree.SetIndex(uint64(index / 128))

		for i := range blocks {
			tree.Push(blocks[i])

		}
		root, path, _, _ = tree.Prove()

	}
	return root, path
}
