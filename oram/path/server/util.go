package server

import (
	"fmt"
	"math"
	"math/big"
	"runtime"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/dadantas/go_proof/mycrypto"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

type Precomputed struct {
	C  []mycircuits.PathORAMBlock
	HC []mycircuits.ElgamalCiphertext

	zd, zh, zf []*big.Int
}

func (s *Server) precompute(merged []oram_utils.PathBlock) {
	start := time.Now()

	// Generate Fiat-Shamir randomness
	tr := merged[0].Inner.BuildFiatTranscript()
	for i := range merged {
		merged[i].Inner.ContributeToTranscript(tr)
	}
	zd, zh, zf := merged[0].Inner.GetFiatArrays(tr)
	utils.LogTime(start, "server_fiat", "Generated Fiat-Shamir challenges")

	precomputed := &Precomputed{
		C:  make([]mycircuits.PathORAMBlock, len(merged)),
		HC: make([]mycircuits.ElgamalCiphertext, len(merged)),
		zd: zd,
		zh: zh,
		zf: zf,
	}
	utils.ParallelMap(merged, func(b oram_utils.PathBlock, i int) *mycircuits.PathORAMBlock {
		//homomorphic hash
		precomputed.C[i], precomputed.HC[i] = b.ToCircuit(precomputed.zd, precomputed.zh, precomputed.zf)
		return nil
	}, runtime.NumCPU())

	utils.LogTime(start, "server_precompute", fmt.Sprintf("Precomputed %d blocks", len(merged)))
	s.chanPrecomputed <- precomputed // Send precomputed data to the channel
}

func (s *Server) genAssignment(leaf int, pmUpdate mycrypto.ElGamalCiphertext, pathStash []oram_utils.PathBlock) (*mycircuits.ValidPathEvict, error) {
	precomputed := <-s.chanPrecomputed // Receive precomputed data from the channel
	defer utils.LogTime(time.Now(), "server_gen_assignment", "Generating assignment for path eviction")
	lenPathStash := len(pathStash)
	// Verify the proof
	publicAssignment := mycircuits.ValidPathEvict{
		Y: tedwards.Point{
			X: s.config.Y.X,
			Y: s.config.Y.Y,
		},
		Update:     pmUpdate.ToCircuit(),
		C:          precomputed.C,
		D:          make([]mycircuits.PathORAMBlock, lenPathStash),
		HC:         precomputed.HC,
		HD:         make([]mycircuits.ElgamalCiphertext, lenPathStash),
		P:          make([]frontend.Variable, lenPathStash),
		L:          leaf,
		Z:          s.config.BucketSize,
		TreeHeight: s.config.TreeHeight,
		MkPath:     make([]frontend.Variable, 1+int(math.Ceil(math.Log2(float64(s.config.MaxClients))))),
	}
	publicAssignment.OwnerPub.Assign(tedwardsId.BLS12_381, s.config.OwnerPub.Bytes())
	utils.ParallelMap(pathStash, func(b oram_utils.PathBlock, i int) *mycircuits.PathORAMBlock {
		//homomorphic hash
		publicAssignment.D[i], publicAssignment.HD[i] = b.ToCircuit(precomputed.zd, precomputed.zh, precomputed.zf)
		return nil
	}, runtime.NumCPU())

	hasher := mimc.NewMiMC()
	hasher.Write((*s.nonce)[:])
	frHash := hasher.Sum(nil)
	publicAssignment.OwnerSig.R.X = 1
	publicAssignment.OwnerSig.R.Y = 1
	publicAssignment.OwnerSig.S = 1
	publicAssignment.Nonce = frHash[:]

	return &publicAssignment, nil
}
