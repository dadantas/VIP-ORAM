package owner

import (
	"errors"
	"fmt"
	"math/big"
	"math/rand"
	"runtime"
	"time"

	crand "crypto/rand"
	"crypto/sha256"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/signature"
	"github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/mycrypto/bgw"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/client"
	"github.com/dadantas/go_proof/oram/path/server"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/rs/zerolog/log"
)

type Owner struct {
	client.Client

	//for each block what can each client do
	WriteControl [][]bool
	ReadControl  [][]bool

	Signer     *signature.Signer
	Signatures [][]byte
	Sys        *bgw.BGWSystem
}

// Intializes the owner and the inner client, also updates the ORAM configuration with the public key Y
func (o *Owner) InitOwner(oramConfig *config.ORAMConfig, zkConfig *config.ZKConfig, server *server.Server) error {
	x, Y := mycrypto.GenKeyPair()
	oramConfig.Y = *Y
	log.Info().Msgf("Setting up broadcast scheme")
	o.Sys = &bgw.BGWSystem{}
	err := o.Sys.Setup(oramConfig.MaxClients)
	if err != nil {
		return fmt.Errorf("failed to setup BGWSystem: %w", err)
	}

	readConfig := &config.PersonalConfig{
		PK: o.Sys.PK,
		Di: o.Sys.Di[0],
	}

	//create new aes key
	o.AccessKey = make([]byte, 32) // 32 bytes for AES-256 key size
	crand.Read(o.AccessKey)        // Fill with random bytes
	o.Init(0, oramConfig, zkConfig, readConfig, server, o.AccessKey, *x)

	o.WriteControl = make([][]bool, oramConfig.N)
	o.ReadControl = make([][]bool, oramConfig.N)
	for i := range o.ReadControl {
		o.WriteControl[i] = make([]bool, oramConfig.MaxClients)
		o.ReadControl[i] = make([]bool, oramConfig.MaxClients)
	}
	o.SetFullAccess()
	return nil
}

func (o *Owner) InitFrom(sys *bgw.BGWSystem, acConfig *config.PersonalConfig, oramConfig *config.ORAMConfig, zkConfig *config.ZKConfig, server *server.Server, accessKey []byte, x *big.Int) error {
	o.Sys = sys

	o.AccessKey = accessKey
	o.Init(0, oramConfig, zkConfig, acConfig, server, o.AccessKey, *x)

	o.WriteControl = make([][]bool, oramConfig.N)
	o.ReadControl = make([][]bool, oramConfig.N)
	for i := range o.WriteControl {
		o.WriteControl[i] = make([]bool, oramConfig.MaxClients)
	}
	for i := range o.ReadControl {
		o.ReadControl[i] = make([]bool, oramConfig.MaxClients)
	}
	o.SetFullAccess()
	return nil
}

func (o *Owner) SetFullAccess() {
	for i := range o.Config.N {
		o.ReadControl[i][0] = true  // Owner can read all blocks
		o.WriteControl[i][0] = true // Owner can write all blocks
	}
}

func (o *Owner) UpdateAccessControl(clientId, blockId int, canRead, canWrite bool) error {
	if err := o.validateClientBlockId(clientId, blockId); err != nil {
		return err
	}
	if o.ReadControl[blockId][clientId] == canRead && o.WriteControl[blockId][clientId] == canWrite {
		return nil // No change needed
	}
	if !canRead && canWrite {
		canRead = true
		log.Warn().Msgf("Enabling read access for client %d on block %d", clientId, blockId)
	}
	// Update subset
	o.ReadControl[blockId][clientId] = canRead   // Update the read control for the client
	o.WriteControl[blockId][clientId] = canWrite // Update the write control for the client
	// Re-encrypt data
	_, err := o.Access(blockId, nil)
	return err
}

func (o *Owner) CheckAccessControl(clientId, blockId int, isWrite bool) (bool, error) {
	if err := o.validateClientBlockId(clientId, blockId); err != nil {
		return false, err
	}

	if isWrite {
		return o.WriteControl[blockId][clientId], nil
	}
	return o.ReadControl[blockId][clientId], nil
}

func (o *Owner) GenerateInitialData(cfg *config.ORAMConfig) ([]oram_utils.PathBlock, []oram_utils.PathBlock) {
	N := o.Config.N
	blockSizeWithIV := o.Config.BlockSize + 16
	hdrLen := mycrypto.CountPoints(o.Sys.PK.Params.HdrBytesLen())
	//Generate identifiers
	privateKey, err := eddsa.New(tedwardsId.BLS12_381, crand.Reader)
	if err != nil {
		panic(fmt.Errorf("failed to generate EDDSA key: %v", err))
	}
	tokens := GenerateTokens(&privateKey, cfg.MaxClients)
	o.ACConfig.IdToken = tokens[o.Id]
	o.Signatures = tokens
	o.Signer = &privateKey

	cfg.OwnerPub = privateKey.Public()
	// Generate zero-encrypted data
	ownerKey := &bgw.KeyPair{}
	err = ownerKey.GetEncryptionKey([]int{o.Id}, o.Sys)
	if err != nil {
		panic(fmt.Errorf("failed to get owner encryption key: %w", err))
	}
	ownerReadHdr := mycrypto.FullElGamalEnc(ownerKey.Hdr.Bytes(), &cfg.Y)
	emptyBlockData, err := mycrypto.WrapBroadcastCiphertext(ownerReadHdr, []int{o.Id}, make([]byte, cfg.BlockSize), &o.X, 0, o.ACConfig.Di, o.Sys.PK)
	if err != nil {
		panic(fmt.Errorf("failed to wrap broadcast ciphertext: %w", err))
	}
	writelist := make([]bool, cfg.MaxClients)
	writelist[o.Id] = true
	kBytes := ownerKey.K.Bytes()
	key := sha256.Sum256(kBytes[:])
	writeHeader := GetWriteHeader(writelist, key[:], o.Config.MaxClients, o.Signer, &cfg.Y)
	// Shuffle block addresses
	blockShuffled := rand.Perm(N)
	initialDb := make([]oram_utils.PathBlock, N)
	pSubset := access.EncryptSubset(utils.BoolToBitmap(writelist), o.AccessKey, &cfg.Y) //alone to reuse in dummy blocks
	ownerReadHdr = append(pSubset, ownerReadHdr...)                                     // Prepend the subset to the read header
	assignBlock := func(i, pos, curHeight int) oram_utils.PathBlock {
		addr := blockShuffled[i]
		leaf := oram_utils.GetValidSubPath(cfg.TreeHeight, curHeight, pos)

		metadata := oram_utils.GetBlockMetadata(leaf, addr, &cfg.Y)
		inner := &access.InnerBlock{
			ReadHeader:  ownerReadHdr,
			WriteHeader: writeHeader,
			Data:        emptyBlockData,
		}
		return oram_utils.PathBlock{Metadata: *metadata, Inner: inner}
	}

	initialDb = utils.ParallelMap(initialDb, func(_ oram_utils.PathBlock, i int) oram_utils.PathBlock {
		pos := i / cfg.BucketSize
		height := calculateHeight(pos, cfg.TreeHeight)
		return assignBlock(i, pos, height)
	}, runtime.NumCPU())

	// Fill stash with dummy blocks
	stashSize := cfg.TreeHeight * cfg.BucketSize
	initialStash := make([]oram_utils.PathBlock, stashSize)
	for i := range initialStash {
		initialStash[i] = *oram_utils.GetDummyPathBlock(cfg.TreeHeight, blockSizeWithIV, hdrLen, &cfg.Y)
		initialStash[i].Inner.ReadHeader = ownerReadHdr
		initialStash[i].Inner.WriteHeader = writeHeader
	}

	return initialDb, initialStash
}

// Helper to determine the current tree height based on position
func calculateHeight(pos, maxHeight int) int {
	height, fit := 0, 1
	for height < maxHeight-1 && pos >= fit {
		height++
		fit += 1 << height
	}
	return height
}

func (c *Owner) CheckReadPermission(addr int) bool {
	return true
}
func (c *Owner) CheckWritePermission(addr int) bool {
	return true
}

func (o *Owner) Access(addr int, data []byte) ([]byte, error) {
	o.Mu.Lock()
	log.Info().Str("client_id", fmt.Sprintf("%d", o.Id)).
		Str("action", "access").
		Int("address", addr).
		Msg("Client accessing ORAM address")
	fullStart := time.Now()
	defer utils.LogTime(fullStart, "owner_side_access", fmt.Sprintf("Owner: Access operation for address %d", addr))
	numCPU := runtime.NumCPU() // Get the number of CPU cores available
	if addr < 0 || addr >= o.Config.N {
		return nil, errors.New("address out of bounds")
	}
	var res []byte
	encPm, nonce, err := o.Server.GetPM()
	if err != nil {
		o.End()
		return nil, fmt.Errorf("failed to get position map: %w", err)
	}
	leaf := -1
	utils.ParallelMap(encPm, func(meta mycrypto.ElGamalCiphertext, i int) int {
		if leaf != -1 {
			return 0
		}
		dec := mycrypto.ElgamalDecrypt(&meta, &o.X)
		if dec.IsZero() {
			return 0
		}
		og := mycrypto.MapFromCurve([]twistededwards.PointAffine{*dec}, 3*8)
		l, bAddr := oram_utils.FromMetadataBytes(og)
		if bAddr < 0 || bAddr >= o.Config.N {
			log.Error().Int("bAddr", bAddr).Int("leaf", l).Msgf("Error decrypting ((%s, %s), (%s, %s))", meta.C[0].X.String(), meta.C[0].Y.String(), meta.C[1].X.String(), meta.C[1].Y.String())
		}
		if bAddr == addr {
			leaf = l
		}
		return 0
	}, numCPU)

	path, stash, err := o.Server.Read(leaf)
	if err != nil {
		o.End()
		return nil, err // Return error if reading from server fails
	}
	merged := append(path, stash...)
	var outPrecomputed *chan *client.Precomputed = nil
	out := make(chan *client.Precomputed, 1)
	outPrecomputed = &out
	go o.Precompute(addr, merged, out) // Precompute part of the assignment for the zero-knowledge proof circuit in a separate goroutine

	newLeaf := oram_utils.GenRandLeaf(o.Config.TreeHeight)

	start := time.Now()
	var oldi, newi int
	var key []byte
	var block *access.InnerBlock
	leafs := utils.ParallelMap(merged, func(b oram_utils.PathBlock, i int) int {
		leaf, bAddr := oram_utils.FromMetadataCiphertext(&b, &o.X) // Extract the leaf index and address from the block metadata
		if bAddr == addr {
			block = b.Inner
			oldi = i
			leaf = newLeaf // Update the leaf index to the new leaf
		}
		return leaf
	}, numCPU)
	utils.LogTime(start, "client_block_unwrap", fmt.Sprintf("Client %d: Decoded metadata and retrieved data for address %d", o.Id, addr))

	start = time.Now()
	perm := oram_utils.Evict(leafs, leaf, o.Config.TreeHeight, o.Config.BucketSize)
	utils.LogTime(start, "client_evict_gen", fmt.Sprintf("Client %d: Created eviction permutation for address %d", o.Id, addr))

	start = time.Now()
	newMerged := oram_utils.ApplyPermutation(merged, perm, &o.Config.Y) // Apply the permutation and refresh encryptions
	//find where the block went
	for i, p := range perm {
		if p == oldi {
			newi = i // Store the index of the new pathstash
		}
	}
	utils.LogTime(start, "client_shuffle", fmt.Sprintf("Client %d: Applied permutation for address %d", o.Id, addr))

	if block != nil {
		newBlock := &oram_utils.PathBlock{}
		newBlock.Metadata = *oram_utils.GetBlockMetadata(newLeaf, addr, &o.Config.Y)

		res, key, newBlock.Inner, err = o.AccessBlock(block, addr, newLeaf, data)
		if err != nil {
			o.End()
			return nil, fmt.Errorf("failed to access block: %w", err)
		}
		newMerged[newi] = *newBlock // Update the block in the new pathstash
	}
	utils.LogTime(start, "client_block_update", fmt.Sprintf("Client %d: Updated block in pathstash for address %d", o.Id, addr))

	// Generate a zero-knowledge proof for the operation´
	proof := (*groth16.Proof)(nil)
	proof, err = o.GenProof(data != nil, leaf, addr, oldi, key, nonce, merged, newMerged, perm, outPrecomputed)
	if err != nil {
		o.End()
		return nil, fmt.Errorf("failed to generate proof: %w", err) // Return error if proof generation fails
	}
	go func(path []oram_utils.PathBlock, stash []oram_utils.PathBlock, proof groth16.Proof) {
		err = o.Server.Write(path, stash, &proof)
		if err != nil {
			log.Warn().Err(err).Str("label", "owner_access").
				Msg("Failed to write to server")
		}
		o.End() // End the server connection
		utils.LogTime(fullStart, "owner_access", fmt.Sprintf("Owner: Completed access operation for address %d", addr))
	}(newMerged[:len(newMerged)/2], newMerged[len(newMerged)/2:], *proof)

	return res, nil // Return the decrypted data
}

func toSubset(canRead []bool) []int {
	subset := make([]int, 0, len(canRead))
	for i, can := range canRead {
		if can {
			subset = append(subset, i) // Collect clients that can read this block
		}
	}
	return subset
}
