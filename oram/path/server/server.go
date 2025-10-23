package server

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/config"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/rs/zerolog/log"

	crand "crypto/rand"
)

const MAX_TIME = 30 * time.Second

type Server struct {
	config   *config.ORAMConfig // ORAM configuration settings
	zkConfig *config.ZKConfig   // Zero-knowledge configuration settings

	maxClient int // Maximum number of clients

	// Tree
	resets int                          // Number of times the position map has been reset if client sends reset < current resets send full db pm
	pm     []mycrypto.ElGamalCiphertext // Position map storing changes to pm resets when length(pm) == N+stashSize
	db     []oram_utils.PathBlock       // Database represented as a flattened tree structure
	stash  []oram_utils.PathBlock       // Stash for overflow blocks

	nonce *[]byte

	// current working leaf
	workingLeaf *int                    // Current working leaf index for the path ORAM
	readPath    *[]oram_utils.PathBlock // Path read from the ORAM

	chanPrecomputed chan *Precomputed // Channel for precomputed data

	Timeout time.Duration // Timeout in seconds for client operations
	mu      sync.Mutex
}

const Default_TIMEOUT = time.Second * time.Duration(30)

func (s *Server) Init(config *config.ORAMConfig, zkConfig *config.ZKConfig) {
	s.config = config
	s.zkConfig = zkConfig
	s.maxClient = config.MaxClients + 1 // +1 for the owner

	s.db = make([]oram_utils.PathBlock, config.N)
	s.stash = make([]oram_utils.PathBlock, config.TreeHeight*config.BucketSize)
	s.pm = make([]mycrypto.ElGamalCiphertext, 0)

	s.chanPrecomputed = make(chan *Precomputed, 1)
	s.Timeout = Default_TIMEOUT
}

func (s *Server) End() error {
	if s.nonce != nil {
		s.nonce = nil
		s.mu.Unlock()
	}
	return nil
}

func (s *Server) IsClosed() bool {
	// Check if the server is closed
	return s.db == nil && s.stash == nil
}

func (s *Server) NewConnection() error { return nil }

func (s *Server) SetInitialData(db []oram_utils.PathBlock, stash []oram_utils.PathBlock) error {
	// Set initial data for the ORAM server
	if len(db) > len(s.db) {
		return errors.New("db length exceeds database size")
	}
	if len(stash) > len(s.stash) {
		return errors.New("stash length exceeds stash size")
	}

	s.db = db
	s.stash = stash
	return nil
}

func (s *Server) GetPM(resets int) ([]mycrypto.ElGamalCiphertext, []byte, int, error) {

	s.mu.Lock() //unlocked after full access pm -> read -> write
	if s.nonce != nil {
		return nil, nil, 0, errors.New("operation in progress")
	}
	var pm []mycrypto.ElGamalCiphertext
	if resets < s.resets {
		// Get the position map updates
		pm = make([]mycrypto.ElGamalCiphertext, len(s.db)+len(s.stash))
		for i, b := range s.db {
			pm[i] = b.Metadata
		}
		for i, b := range s.stash {
			pm[len(s.db)+i] = b.Metadata
		}
	} else {
		// send only the updates since last reset
		pm = s.pm
	}
	nonce := make([]byte, 16)
	crand.Read(nonce)
	s.nonce = &nonce
	time.AfterFunc(s.Timeout, func() {
		if s.nonce != nil && s.nonce == &nonce {
			s.End()
		}
	})
	return pm, nonce, s.resets, nil
}

func (s *Server) Read(leaf int) ([]oram_utils.PathBlock, []oram_utils.PathBlock, error) {
	if s.nonce == nil {
		return nil, nil, errors.New("order of operations is invalid")
	}
	// Read the path ORAM for the given leaf
	if leaf < 0 || leaf >= 1<<s.config.TreeHeight {
		return nil, nil, fmt.Errorf("leaf index %d out of bounds for height %d", leaf, s.config.TreeHeight)
	}

	path := oram_utils.GetPathFromLeafIndex(leaf, s.config.TreeHeight)

	readPath := make([]oram_utils.PathBlock, len(path)*s.config.BucketSize)
	for i, index := range path {
		for j := 0; j < s.config.BucketSize; j++ {
			ind := index*s.config.BucketSize + j
			if ind < 0 || ind >= len(s.db) {
				return nil, nil, fmt.Errorf("index %d out of bounds in read path for leaf %d", ind, leaf)
			}
			readPath[i*s.config.BucketSize+j] = s.db[ind]
		}
	}

	s.workingLeaf = &leaf                        // Update the current working leaf
	combinedPath := append(readPath, s.stash...) // Concatenate readPath and stash
	s.readPath = &combinedPath                   // Initialize readPath with the combined path and stash
	go s.precompute(combinedPath)                // Precompute part of the assignment for the zero-knowledge proof circuit in a separate goroutine
	return readPath, s.stash, nil
}

func (s *Server) Write(path []oram_utils.PathBlock, stash []oram_utils.PathBlock, pmUpdate mycrypto.ElGamalCiphertext, proof *groth16.Proof) error {
	if s.nonce == nil {
		return errors.New("order of operations is invalid")
	}
	defer utils.LogTime(time.Now(), "server_write", "Write operation completed")
	defer s.End()
	if s.workingLeaf == nil || s.readPath == nil {
		return errors.New("invalid sequence of operations: Read must be called before Write")
	}
	pathStash := append(path, stash...) // Combine path and stash for the write operation
	leaf := *s.workingLeaf
	publicAssignment, err := s.genAssignment(leaf, pmUpdate, pathStash)
	if err != nil {
		return fmt.Errorf("server: failed to generate assignment: %w", err)
	}
	log.Debug().Msgf("Server Assignment: %v", publicAssignment.Nonce)
	publicWitness, err := frontend.NewWitness(publicAssignment, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return fmt.Errorf("server: failed to create public witness: %w", err)
	}

	// Verify the proof
	err = groth16.Verify(*proof, *s.zkConfig.VK, publicWitness)
	if err != nil {
		log.Warn().Err(err).Msg("Proof verification failed")
		return fmt.Errorf("proof verification failed: %w", err)
	}

	// Update the position map with the new metadata
	pathIndices := oram_utils.GetPathFromLeafIndex(leaf, s.config.TreeHeight)

	for i, index := range pathIndices {
		if index < 0 || index >= len(s.db) {
			return errors.New("index out of bounds in write path")
		}
		for j := 0; j < s.config.BucketSize; j++ {
			ind := index*s.config.BucketSize + j
			if ind < 0 || ind >= len(s.db) {
				return errors.New("index out of bounds in write path")
			}
			if i*s.config.BucketSize+j >= len(path) {
				return fmt.Errorf("path index %d out of bounds for path length %d", i*s.config.BucketSize+j, len(path))
			}
			s.db[ind] = path[i*s.config.BucketSize+j]
		}
	}

	// Update the stash with the new data
	s.stash = stash
	s.pm = append(s.pm, pmUpdate)
	if len(s.pm) > len(s.db) {
		s.pm = make([]mycrypto.ElGamalCiphertext, 0)
		s.resets++
	}

	return nil
}
