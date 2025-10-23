package config

import (
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"math"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards/eddsa"
	"github.com/consensys/gnark-crypto/signature"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/dadantas/go_proof/mycrypto/bgw"
)

type ORAMConfig struct {
	DbSize int // Total size of the database in bytes
	N      int // Number of blocks in the database (DbSize / BlockSize)

	OwnerPub   signature.PublicKey //owner signing PubKey
	TreeHeight int                 // Height of the ORAM tree
	BucketSize int                 // Number of blocks in a bucket
	BlockSize  int                 // Size of each block in bytes

	MaxClients int // Maximum number of clients that can access the ORAM

	Y twistededwards.PointAffine // Public key for ElGamal encryption

}

func (cfg *ORAMConfig) ComputeTreeSize() {
	cfg.N = cfg.DbSize/cfg.BlockSize - cfg.BucketSize                                                       // Number of blocks in the database
	cfg.TreeHeight = int(math.Log2(float64(cfg.DbSize) / float64(cfg.BlockSize) / float64(cfg.BucketSize))) //root counts as treeheight 1
}

// ORAM Config to readable json
func (cfg *ORAMConfig) ToJSON() ([]byte, error) {
	yBytes := cfg.Y.Bytes()

	// Define JSON-friendly struct
	type jsonConfig struct {
		DbSize     int    `json:"db_size"`
		N          int    `json:"n"`
		TreeHeight int    `json:"tree_height"`
		BucketSize int    `json:"bucket_size"`
		BlockSize  int    `json:"block_size"`
		MaxClients int    `json:"max_clients"`
		Y          string `json:"y"` // Base64 string
		OwnerPub   string `json:"owner_pub"`
	}

	jcfg := jsonConfig{
		DbSize:     cfg.DbSize,
		N:          cfg.N,
		TreeHeight: cfg.TreeHeight,
		BucketSize: cfg.BucketSize,
		BlockSize:  cfg.BlockSize,
		MaxClients: cfg.MaxClients,
		Y:          base64.StdEncoding.EncodeToString(yBytes[:]),

		OwnerPub: base64.StdEncoding.EncodeToString(cfg.OwnerPub.Bytes()),
	}

	return json.Marshal(jcfg)
}

func (cfg *ORAMConfig) FromJSON(data []byte) error {
	type jsonConfig struct {
		DbSize     int    `json:"db_size"`
		N          int    `json:"n"`
		TreeHeight int    `json:"tree_height"`
		BucketSize int    `json:"bucket_size"`
		BlockSize  int    `json:"block_size"`
		MaxClients int    `json:"max_clients"`
		Y          string `json:"y"` // Base64 string
		OwnerPub   string `json:"owner_pub"`
	}

	var jcfg jsonConfig
	if err := json.Unmarshal(data, &jcfg); err != nil {
		return err
	}

	cfg.DbSize = jcfg.DbSize
	cfg.N = jcfg.N
	cfg.TreeHeight = jcfg.TreeHeight
	cfg.BucketSize = jcfg.BucketSize
	cfg.BlockSize = jcfg.BlockSize
	cfg.MaxClients = jcfg.MaxClients
	yBytes, err := base64.StdEncoding.DecodeString(jcfg.Y)
	if err != nil {
		return err
	}
	cfg.Y.SetBytes(yBytes)
	ownerPubBytes, err := base64.StdEncoding.DecodeString(jcfg.OwnerPub)
	if err != nil {
		return err
	}
	cfg.OwnerPub = &eddsa.PublicKey{}
	cfg.OwnerPub.SetBytes(ownerPubBytes)

	return nil
}

type ZKConfig struct {
	PK  *groth16.ProvingKey
	VK  *groth16.VerifyingKey
	CCS *constraint.ConstraintSystem
}

func (zk *ZKConfig) WriteToFiles(pkFile, vkFile, ccsFile string) error {
	if pkFile != "" {
		pkFile, err := os.Create(pkFile)
		if err != nil {
			panic(err)
		}
		defer pkFile.Close()
		if _, err := (*zk.PK).WriteTo(pkFile); err != nil {
			return err
		}
	}
	if vkFile != "" {
		vkFile, err := os.Create(vkFile)
		if err != nil {
			panic(err)
		}
		defer vkFile.Close()
		if _, err := (*zk.VK).WriteTo(vkFile); err != nil {
			return err
		}
	}
	if ccsFile != "" {
		ccsFile, err := os.Create(ccsFile)
		if err != nil {
			panic(err)
		}
		defer ccsFile.Close()
		if _, err := (*zk.CCS).WriteTo(ccsFile); err != nil {
			return err
		}
	}
	return nil
}

func (zk *ZKConfig) ReadFromFiles(pkFile, vkFile, ccsFile string) error {
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	ccs := groth16.NewCS(ecc.BLS12_381)
	if pkFile != "" {
		pkfile, err := os.Open(pkFile)
		if err != nil {
			panic(err)
		}
		defer pkfile.Close()
		if _, err := pk.ReadFrom(pkfile); err != nil {
			return err
		} else {
			zk.PK = &pk
		}
	}
	if vkFile != "" {
		vkfile, err := os.Open(vkFile)
		if err != nil {
			panic(err)
		}
		defer vkfile.Close()
		if _, err := vk.ReadFrom(vkfile); err != nil {
			return err
		} else {
			zk.VK = &vk
		}
	}
	if ccsFile != "" {
		ccsfile, err := os.Open(ccsFile)
		if err != nil {
			panic(err)
		}
		defer ccsfile.Close()
		if _, err := ccs.ReadFrom(ccsfile); err != nil {
			return err
		} else {
			zk.CCS = &ccs
		}
	}
	return nil
}

type PersonalConfig struct {
	// Broadcast encryption
	PK *bgw.PublicKey     // Public key for the broadcast encryption
	Di *bls12381.G1Affine // Private key for the user

	// Write Control
	IdToken []byte
}

var DEFAULT_ORAM_CONFIG = ORAMConfig{
	DbSize: 1 << 30, //1 GB

	TreeHeight: 30 - 4 - 13, // basically log2(DbSize/BucketSize/BlockSize)
	BucketSize: 4,           //4 blocks per bucket
	BlockSize:  8 * 1 << 10, //8 KB blocks
}

func init() {
	gob.Register(&PersonalConfig{})
}
