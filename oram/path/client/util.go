package client

import (
	"fmt"
	"hash"
	"math"
	"math/big"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/access"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	parallelmerkletree "github.com/dadantas/go_proof/utils/parallel_merkletree"
	"github.com/dadantas/go_proof/zk/mycircuits"
	"github.com/rs/zerolog/log"
)

type Precomputed struct {
	C  []mycircuits.PathORAMBlock
	HC []mycircuits.ElgamalCiphertext

	Zd []*big.Int
	Zh []*big.Int
	Zf []*big.Int
}

func (c *Client) Precompute(addr int, merged []oram_utils.PathBlock, out chan *Precomputed) {
	defer utils.LogTime(time.Now(), "client_precompute", fmt.Sprintf("Client %d: Precomputing for address %d", c.Id, addr))

	lenPathStash := c.Config.TreeHeight * c.Config.BucketSize * 2 // Length of the path and stash combined
	precomputed := &Precomputed{
		C:  make([]mycircuits.PathORAMBlock, lenPathStash),
		HC: make([]mycircuits.ElgamalCiphertext, lenPathStash),
	}

	// fiat shamir
	start := time.Now()
	tr := merged[0].Inner.BuildFiatTranscript()
	for i := range merged {
		merged[i].Inner.ContributeToTranscript(tr)
	}
	zd, zh, zf := merged[0].Inner.GetFiatArrays(tr)
	utils.LogTime(start, "client_fiat", "Generated Fiat-Shamir challenges")

	utils.ParallelMap(merged, func(b oram_utils.PathBlock, i int) *mycircuits.PathORAMBlock {
		//homomorphic hash
		precomputed.C[i], precomputed.HC[i] = b.ToCircuit(zd, zh, zf)
		return nil
	}, runtime.NumCPU())
	precomputed.Zd = zd
	precomputed.Zh = zh
	precomputed.Zf = zf

	out <- precomputed
}

// GenAssignment generates the assignment for the zero-knowledge proof circuit
// Performs homomorphic hashes to make proof independent of blocksize
func (c *Client) GenAssignment(isWrite bool, leaf, addr, oldi int, key, nonce []byte, merged, newMerged []oram_utils.PathBlock, perm []int, pmUpdate *mycrypto.ElGamalCiphertext, precomputed *chan *Precomputed) *mycircuits.ValidPathEvict {
	defer utils.LogTime(time.Now(), "client_gen_assignment", fmt.Sprintf("Client %d: Generating assignment for address %d", c.Id, addr))
	lenPathStash := c.Config.TreeHeight * c.Config.BucketSize * 2 // Length of the path and stash combined
	assignment := mycircuits.ValidPathEvict{
		ClientId: c.Id,

		Update: pmUpdate.ToCircuit(),

		Root:   frontend.Variable(0), // Root of the Merkle tree for write access
		MkPath: make([]frontend.Variable, 1+int(math.Ceil(math.Log2(float64(c.Config.MaxClients))))),

		//BlockIndex: frontend.Variable(ind),
		X: c.X,
		Y: tedwards.Point{
			X: c.Config.Y.X,
			Y: c.Config.Y.Y,
		},
		C:          make([]mycircuits.PathORAMBlock, lenPathStash),
		D:          make([]mycircuits.PathORAMBlock, lenPathStash),
		P:          make([]frontend.Variable, lenPathStash),
		HC:         make([]mycircuits.ElgamalCiphertext, lenPathStash),
		HD:         make([]mycircuits.ElgamalCiphertext, lenPathStash),
		L:          leaf,
		Z:          c.Config.BucketSize,
		TreeHeight: c.Config.TreeHeight,
	}
	var zd, zh, zf []*big.Int
	numCPU := runtime.NumCPU()
	pre := <-*precomputed
	zd = pre.Zd
	zh = pre.Zh
	zf = pre.Zf
	assignment.HC = pre.HC
	assignment.C = pre.C
	utils.ParallelMap(merged, func(b oram_utils.PathBlock, i int) *mycircuits.PathORAMBlock {
		//homomorphic hash
		assignment.D[i], assignment.HD[i] = newMerged[i].ToCircuit(zd, zh, zf)
		assignment.P[i] = perm[i]
		return nil
	}, numCPU)

	if isWrite {
		root, path := c.GetWriteAccessProof(merged[oldi].Inner, key)
		for i := range path {
			assignment.MkPath[i] = path[i]
		}
		assignment.Root = root
	} else {
		// can be whatever > 0 wont be considered inside zkproof
		for i := range assignment.MkPath {
			assignment.MkPath[i] = 1
		}
		assignment.Root = 1
	}

	assignment.OwnerPub.Assign(tedwardsId.BLS12_381, c.Config.OwnerPub.Bytes())
	assignment.IdToken.Assign(tedwardsId.BLS12_381, c.ACConfig.IdToken)
	assignment.OwnerSig.R.X = 1
	assignment.OwnerSig.R.Y = 1
	assignment.OwnerSig.S = 1

	hasher := mimc.NewMiMC()
	hasher.Write(nonce[:])
	frHash := hasher.Sum(nil)
	assignment.Nonce = frHash[:]
	return &assignment
}

func (c *Client) AccessBlock(b *access.InnerBlock, addr, newLeaf int, data []byte) (res, key []byte, newInner *access.InnerBlock, err error) {
	subset, readHeader := access.RecoverSubset(b.ReadHeader, c.Config.MaxClients, c.AccessKey, &c.X)
	if !utils.Contains(subset, c.Id) {
		log.Warn().Int("client_id", c.Id).Int("addr", addr).
			Msgf("Client does not have read access to address %d", addr)
		return nil, nil, b.RerandBlock(&c.Config.Y), fmt.Errorf("client does not have read access to address %d", addr)
	}
	key, res, err = mycrypto.UnwrapBroadCastedCiphertext(readHeader, subset, b.Data, c.Config.BlockSize, &c.X, c.Id, c.ACConfig.Di, c.ACConfig.PK)
	var newData []mycrypto.ElGamalCiphertext
	if data != nil && key != nil {
		// If data is provided, encrypt it and create a new block
		newData, err = mycrypto.WrapCiphertext(data, key, &c.Config.Y)
		if err != nil {
			log.Error()
			return nil, nil, b.RerandBlock(&c.Config.Y), fmt.Errorf("failed to wrap broadcast ciphertext: %w", err)
		}
	}

	newInner = b.RerandBlock(&c.Config.Y)
	if newData != nil {
		newInner.Data = newData
	}

	return res, key, newInner, err
}

func (c *Client) GetWriteAccessProof(b *access.InnerBlock, key []byte) (mkroot []byte, mkpath [][]byte) {
	canWrite, _ := access.RecoverSubset(b.WriteHeader[1:], c.Config.MaxClients, key, &c.X)
	mkleafs := make([][]byte, c.Config.MaxClients)
	for i := range canWrite {
		mkleafs[i] = utils.IntToHashedElem(canWrite[i])
	}
	for i := range mkleafs {
		if len(mkleafs[i]) == 0 {
			mkleafs[i] = make([]byte, 32)
		}
	}
	root, path := parallelmerkletree.BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, mkleafs, c.Id, runtime.NumCPU())
	return root, path
}

func (c *Client) ReadLeaf(addr int, updates []mycrypto.ElGamalCiphertext, fullPM bool) (l int, err error) {
	defer utils.LogTime(time.Now(), "client_pm_decrypt", fmt.Sprintf("Client %d: Decrypted position map for address %d", c.Id, addr))
	atomicVersions := make([]atomic.Int64, c.Config.N)
	for i := range atomicVersions {
		atomicVersions[i].Store(int64(-1))
	}
	waitGroup := sync.WaitGroup{} // wait group for the pm decryption
	if fullPM {
		c.EncPM = make([]*mycrypto.ElGamalCiphertext, len(updates))
		for i := range updates {
			c.EncPM[i] = &updates[i]
		}
		for i := range c.LocalPM {
			c.LocalPM[i] = -1
		}
	}
	// first find if target address was updated
	if !fullPM {
		waitGroup.Add(1)
		go func() {
			utils.ParallelMap(updates[c.ReadUpdate:], func(meta mycrypto.ElGamalCiphertext, i int) int {
				dec := mycrypto.ElgamalDecrypt(&meta, &c.X)
				if dec.IsZero() {
					return 0
				}
				og := mycrypto.MapFromCurve([]twistededwards.PointAffine{*dec}, 3*8)
				l, bAddr := oram_utils.FromMetadataBytes(og)
				if bAddr < 0 || bAddr >= c.Config.N {
					log.Error().Int("bAddr", bAddr).Int("leaf", l).Msgf("Error decrypting ((%s, %s), (%s, %s))", meta.C[0].X.String(), meta.C[0].Y.String(), meta.C[1].X.String(), meta.C[1].Y.String())
				}
				if i > int(atomicVersions[bAddr].Load()) {
					atomicVersions[bAddr].Store(int64(i))
					c.LocalPM[bAddr] = l
				}
				return 0
			}, runtime.NumCPU())
			waitGroup.Done()
		}()
		waitGroup.Wait()
		leaf := c.LocalPM[addr]
		if leaf != -1 {
			return leaf, nil
		}
	}
	// Not found in updates, decrypt from encPM
	waitGroup.Add(1)
	go func() {
		utils.ParallelMap(c.EncPM, func(meta *mycrypto.ElGamalCiphertext, i int) int {
			if atomicVersions[addr].Load() != -1 || c.LocalPM[addr] != -1 { // only need to find the target address
				return 0
			}
			dec := mycrypto.ElgamalDecrypt(meta, &c.X)
			if dec.IsZero() {
				return 0
			}
			og := mycrypto.MapFromCurve([]twistededwards.PointAffine{*dec}, 3*8)
			l, bAddr := oram_utils.FromMetadataBytes(og)
			if bAddr < 0 || bAddr >= c.Config.N {
				log.Error().Int("bAddr", bAddr).Int("leaf", l).Msgf("Error decrypting ((%s, %s), (%s, %s))", meta.C[0].X.String(), meta.C[0].Y.String(), meta.C[1].X.String(), meta.C[1].Y.String())
			}
			if i > int(atomicVersions[bAddr].Load()) {
				atomicVersions[bAddr].Store(int64(i))
				c.LocalPM[bAddr] = l
				if bAddr == addr {
					waitGroup.Done() // if full pm then there arent multiple updates for the same address
				}
			}
			return 0
		}, runtime.NumCPU())
	}()
	waitGroup.Wait()
	if c.LocalPM[addr] != -1 {
		return c.LocalPM[addr], nil
	}
	return -1, fmt.Errorf("failed to decrypt position map for address %d", addr)
}
