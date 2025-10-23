package owner

import (
	"crypto/sha256"
	"fmt"
	"hash"
	"runtime"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/signature"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/mycrypto/bgw"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/oram/path/client"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	parallelmerkletree "github.com/dadantas/go_proof/utils/parallel_merkletree"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

func (o *Owner) validateClientBlockId(clientId, blockId int) error {
	if clientId <= 0 || clientId >= o.Config.MaxClients {
		return fmt.Errorf("client ID %d out of range", clientId)
	}
	if blockId < 0 || blockId >= o.Config.N {
		return fmt.Errorf("block ID %d out of range", blockId)
	}
	return nil
}

func GenerateTokens(signer *signature.Signer, n int) [][]byte {
	Signatures := make([][]byte, n)
	hasher := mimc.NewMiMC()
	for i := 0; i < n; i++ {
		identifier := utils.IntToHashedElem(i)
		id := fr.Element{}
		id.SetBytes(identifier)
		bytes := id.Bytes()
		signature, err := (*signer).Sign(bytes[:], hasher)
		if err != nil {
			panic(fmt.Errorf("failed to sign message: %v", err))
		}

		Signatures[i] = signature[:]
		hasher.Reset()
	}
	return Signatures
}

func GetWriteHeader(canWrite []bool, key []byte, maxClients int, signer *signature.Signer, Y *twistededwards.PointAffine) []mycrypto.ElGamalCiphertext {
	// Create a write header with the subset
	mkleafs := make([][]byte, maxClients)
	for i := 0; i < len(mkleafs); i++ {
		if canWrite[i] {
			mkleafs[i] = utils.IntToHashedElem(i)
		} else {
			mkleafs[i] = make([]byte, 32)
		}
	}
	root, _ := parallelmerkletree.BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, mkleafs, 0, runtime.NumCPU())
	r := utils.RandScalar()
	subset := access.EncryptSubset(utils.BoolToBitmap(canWrite), key, Y) //alone to reuse in dummy blocks

	writeheader := []mycrypto.ElGamalCiphertext{*mycrypto.ElgamalEncrypt(mycrypto.HashToCurve(root), Y, r)}
	writeheader = append(writeheader, subset...) // Write header with the subset of clients who can write
	return writeheader
}

func (o *Owner) GenAssignment(isWrite bool, leaf, addr, oldi int, key, nonce []byte, merged, newMerged []oram_utils.PathBlock, perm []int, pmUpdate *mycrypto.ElGamalCiphertext, precomputed *chan *client.Precomputed) *mycircuits.ValidPathEvict {
	defer utils.LogTime(time.Now(), "owner_gen_assignment", fmt.Sprintf("Owner %d: Generating assignment for address %d", o.Id, addr))
	assignment := o.Client.GenAssignment(isWrite, leaf, addr, oldi, key, nonce, merged, newMerged, perm, pmUpdate, precomputed)
	hasher := mimc.NewMiMC()
	hasher.Write(nonce[:])
	frHash := hasher.Sum(nil)
	signed, err := (*o.Signer).Sign(frHash[:], hasher)
	if err != nil {
		return nil
	}
	assignment.OwnerSig.Assign(tedwardsId.BLS12_381, signed)
	assignment.Nonce = frHash[:]
	return assignment
}

func (o *Owner) GenProof(isWrite bool, leaf, addr, oldi int, key, nonce []byte, merged, newMerged []oram_utils.PathBlock, perm []int, pmUpdate *mycrypto.ElGamalCiphertext, precomputed *chan *client.Precomputed) (*groth16.Proof, error) {
	defer utils.LogTime(time.Now(), "owner_full_gen_proof", fmt.Sprintf("owner %d: Generating proof for address %d", o.Id, addr))
	// Generate the assignment for the zero-knowledge proof circuit
	assignment := o.GenAssignment(isWrite, leaf, addr, oldi, key, nonce, merged, newMerged, perm, pmUpdate, precomputed) // Generate the assignment for the circuit
	// Create a witness for the assignment
	witness, err := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		return nil, fmt.Errorf("failed to create witness: %w", err) // Return error if witness creation fails
	}

	start := time.Now()
	// Generate the proof using the Groth16 protocol
	proof, err := groth16.Prove(*o.ZkConfig.CCS, *o.ZkConfig.PK, witness)
	utils.LogTime(start, "owner_gen_proof", fmt.Sprintf("owner %d: Generated proof for address %d", o.Id, addr))

	if err != nil {
		return nil, fmt.Errorf("failed to generate proof: %w", err) // Return error if proof generation fails
	}

	return &proof, nil // Return the generated proof
}

func (o *Owner) AccessBlock(b *access.InnerBlock, addr, newLeaf int, data []byte) (res, key []byte, newInner *access.InnerBlock, err error) {
	oldData, _, _, err := o.Client.AccessBlock(b, addr, newLeaf, data)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to access block: %w", err)
	}

	keypair := &bgw.KeyPair{}
	err = keypair.GetEncryptionKey(toSubset(o.ReadControl[addr]), o.Sys)
	if err != nil {
		return nil, nil, &access.InnerBlock{}, fmt.Errorf("failed to get encryption key for read control: %w", err) // Return error if getting encryption key fails
	}
	keyBytes := keypair.K.Bytes()
	newKey := sha256.Sum256(keyBytes[:])
	hdrBytes := keypair.Hdr.Bytes()
	//enc with elgamal
	M := mycrypto.MapToCurve(hdrBytes)
	newInner = &access.InnerBlock{}
	newInner.ReadHeader = make([]mycrypto.ElGamalCiphertext, len(M))
	for j := range len(M) {
		r := utils.RandScalar()
		newInner.ReadHeader[j] = *mycrypto.ElgamalEncrypt(&M[j], &o.Config.Y, r)
	}

	newInner.Data, err = mycrypto.WrapCiphertext(oldData, newKey[:], &o.Config.Y)
	if err != nil {
		return nil, nil, newInner, fmt.Errorf("failed to wrap broadcast ciphertext: %w", err) // Return error if wrapping fails
	}
	newInner.ReadHeader = append(access.EncryptSubset(utils.BoolToBitmap(o.ReadControl[addr]), o.AccessKey, &o.Config.Y), newInner.ReadHeader...)

	newWriteHeader := GetWriteHeader(o.WriteControl[addr], newKey[:], o.Config.MaxClients, o.Signer, &o.Config.Y)
	newInner.WriteHeader = newWriteHeader

	return res, key, newInner, err
}
