package client

import (
	"errors"
	"fmt"
	"math/big" //This should be a safe random number generator, math for now just to test the code
	"runtime"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/server"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/rs/zerolog/log"
)

type Client struct {
	CurrentPMResets int // Current reset version of the position map
	ReadUpdate      int // How many current pm updates have been read

	Id int // Client ID, used for identification in the ORAM system

	LocalPM  []int                         // Local copy of the position map
	EncPM    []*mycrypto.ElGamalCiphertext // Encrypted position map stored to prevent needding to decrypt fully
	Config   *config.ORAMConfig            // Configuration for the ORAM client
	ZkConfig *config.ZKConfig              // Configuration for the zero-knowledge proof system
	ACConfig *config.PersonalConfig        // Configuration for the Access Control

	AccessKey []byte // Key used to retrieve access control information

	writeable []int // List of addresses that this client can write to
	readable  []int // List of addresses that this client can read from

	X big.Int // Private key for ElGamal encryption

	Server server.ServerInterface // Reference to the server for ORAM operations
	Mu     sync.Mutex
}

func (c *Client) Init(id int, config *config.ORAMConfig, zkConfig *config.ZKConfig, broadcast *config.PersonalConfig, server server.ServerInterface, accessKey []byte, x big.Int) error {
	if id < 0 {
		return errors.New("client ID must be greater than 0") // Only owner can have ID 0
	}
	c.Id = id
	c.CurrentPMResets = -1 // Start with -1 so the first time it fetches the PM it gets the full one
	c.ReadUpdate = 0
	c.LocalPM = make([]int, config.N)

	c.Config = config
	c.ZkConfig = zkConfig
	c.ACConfig = broadcast

	c.X = x

	c.writeable = make([]int, 0, c.Config.N)
	c.Server = server
	c.AccessKey = accessKey
	c.readable = make([]int, 0, c.Config.N)
	_ = twistededwards.GetEdwardsCurve() // Ensure the Edwards curve is initialized
	return nil
}

func (c *Client) WaitAccessFinished() {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	// Wait for the access operation to finish
	log.Info().Str("client_id", fmt.Sprintf("%d", c.Id)).
		Msg("Waiting for access operation to finish")
	log.Info().Str("client_id", fmt.Sprintf("%d", c.Id)).
		Msg("Access operation finished")
}

func (c *Client) End() error {
	defer c.Mu.Unlock()
	if c.Server != nil {
		return c.Server.End() // End the server connection
	}
	return nil
}

func (c *Client) Access(addr int, data []byte) ([]byte, error) {
	c.Mu.Lock()
	log.Info().Str("client_id", fmt.Sprintf("%d", c.Id)).
		Str("action", "access").
		Int("address", addr).
		Msg("Client accessing ORAM address")
	fullStart := time.Now()
	defer utils.LogTime(fullStart, "client_side_access", fmt.Sprintf("Client %d: Access operation for address %d", c.Id, addr))
	numCPU := runtime.NumCPU() // Get the number of CPU cores available
	if addr < 0 || addr >= c.Config.N {
		return nil, errors.New("address out of bounds")
	}
	var res []byte
	encPm, nonce, resets, err := c.Server.GetPM(c.CurrentPMResets)
	if err != nil {
		c.End()
		return nil, fmt.Errorf("failed to get position map: %w", err)
	}
	fullPM := false
	if resets > c.CurrentPMResets {
		c.CurrentPMResets = resets
		c.ReadUpdate = 0
		fullPM = true
	} else {
		c.ReadUpdate = len(encPm)
	}

	leaf, err := c.ReadLeaf(addr, encPm, fullPM) // Decrypt the position map to get the leaf index for the address
	if err != nil {
		c.End()
		return nil, fmt.Errorf("failed to read leaf from position map: %w", err)
	}
	path, stash, err := c.Server.Read(leaf)
	if err != nil {
		c.End()
		return nil, err // Return error if reading from server fails
	}
	merged := append(path, stash...)
	var outPrecomputed *chan *Precomputed = nil
	out := make(chan *Precomputed, 1)
	outPrecomputed = &out
	go c.Precompute(addr, merged, out) // Precompute part of the assignment for the zero-knowledge proof circuit in a separate goroutine

	newLeaf := oram_utils.GenRandLeaf(c.Config.TreeHeight)

	start := time.Now()
	var oldi, newi int
	var key []byte
	var block *access.InnerBlock
	leafs := utils.ParallelMap(merged, func(b oram_utils.PathBlock, i int) int {
		leaf, bAddr := oram_utils.FromMetadataCiphertext(&b, &c.X) // Extract the leaf index and address from the block metadata
		if bAddr == addr {
			block = b.Inner
			oldi = i
			leaf = newLeaf // Update the leaf index to the new leaf
		}
		return leaf
	}, numCPU)
	utils.LogTime(start, "client_leafs", fmt.Sprintf("Client %d: Decoded metadata and retrieved data for address %d", c.Id, addr))

	start = time.Now()
	perm := oram_utils.Evict(leafs, leaf, c.Config.TreeHeight, c.Config.BucketSize)
	utils.LogTime(start, "client_evict_gen", fmt.Sprintf("Client %d: Created eviction permutation for address %d", c.Id, addr))

	start = time.Now()
	newMerged := oram_utils.ApplyPermutation(merged, perm, &c.Config.Y) // Apply the permutation and refresh encryptions
	//find where the block went
	for i, p := range perm {
		if p == oldi {
			newi = i // Store the index of the new pathstash
		}
	}
	utils.LogTime(start, "client_shuffle", fmt.Sprintf("Client %d: Applied permutation for address %d", c.Id, addr))

	if block != nil {
		newBlock := &oram_utils.PathBlock{}
		newBlock.Metadata = *oram_utils.GetBlockMetadata(newLeaf, addr, &c.Config.Y)

		res, key, newBlock.Inner, err = c.AccessBlock(block, addr, newLeaf, data) // Access the block (read or write)
		if err != nil {
			c.End()
			return nil, fmt.Errorf("failed to access block: %w", err)
		}
		newMerged[newi] = *newBlock // Update the block in the new pathstash
	}
	pmUpdate := mycrypto.ElgamalRerand(&newMerged[newi].Metadata, &c.Config.Y, utils.RandScalar())
	// Generate a zero-knowledge proof for the operation´
	proof := (*groth16.Proof)(nil)
	proof, err = c.GenProof(data != nil, leaf, addr, oldi, key, nonce, merged, newMerged, perm, pmUpdate, outPrecomputed)
	if err != nil {
		c.End()
		return nil, fmt.Errorf("failed to generate proof: %w", err) // Return error if proof generation fails
	}
	go func(path []oram_utils.PathBlock, stash []oram_utils.PathBlock, proof groth16.Proof) {
		err = c.Server.Write(path, stash, *pmUpdate, &proof)
		if err != nil {
			log.Warn().Err(err).Str("client_id", fmt.Sprintf("%d", c.Id)).
				Msg("Failed to write to server")
		}
		c.End() // End the server connection
		utils.LogTime(fullStart, "client_access", fmt.Sprintf("Client %d: Completed access operation for address %d", c.Id, addr))
	}(newMerged[:len(newMerged)/2], newMerged[len(newMerged)/2:], *proof)

	return res, nil // Return the decrypted data
}

func (c *Client) GenProof(isWrite bool, leaf, addr, oldi int, key, nonce []byte, merged, newMerged []oram_utils.PathBlock, perm []int, pmUpdate *mycrypto.ElGamalCiphertext, precomputed *chan *Precomputed) (*groth16.Proof, error) {
	defer utils.LogTime(time.Now(), "client_full_gen_proof", fmt.Sprintf("Client %d: Generating proof for address %d", c.Id, addr))
	// Generate the assignment for the zero-knowledge proof circuit
	assignment := c.GenAssignment(isWrite, leaf, addr, oldi, key, nonce, merged, newMerged, perm, pmUpdate, precomputed) // Generate the assignment for the circuit
	log.Debug().Msgf("Client Assignment: %v", assignment.Nonce)
	// Create a witness for the assignment
	witness, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("failed to create witness: %w", err) // Return error if witness creation fails
	}

	start := time.Now()
	// Generate the proof using the Groth16 protocol
	proof, err := groth16.Prove(*c.ZkConfig.CCS, *c.ZkConfig.PK, witness)
	utils.LogTime(start, "client_gen_proof", fmt.Sprintf("Client %d: Generated proof for address %d", c.Id, addr))

	if err != nil {
		return nil, fmt.Errorf("failed to generate proof: %w", err) // Return error if proof generation fails
	}

	return &proof, nil // Return the generated proof
}
