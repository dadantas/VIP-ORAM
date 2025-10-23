package main

import (
	"bufio"
	"encoding/gob"
	"flag"
	"fmt"
	"math"
	"os"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/owner"
	"github.com/dadantas/go_proof/zk/mycircuits"
	"github.com/rs/zerolog/log"
)

func main() {
	db := flag.Int("db", 30, "Exponent of 2 for DB size (ex. 30 means 2^30 1GB)")
	bs := flag.Int("b", 12, "Block size in 2^exp")
	z := flag.Int("z", 4, "Bucket size")
	pkFile := flag.String("pk", "evict.pk", "Path to the zksnark proving key file")
	vkFile := flag.String("vk", "evict.vk", "Path to the zksnark verification key file")
	ccsFile := flag.String("ccs", "evict.ccs", "Path to the zksnark circuit file")
	broadcastSystemFile := flag.String("broadcastSystem", "broadcast_system.gob", "Path to the broadcast system file")
	configFile := flag.String("config", "oram_config.json", "Path to the ORAM configuration file")
	starterFile := flag.String("starter", "starter.bin", "Path to the starter file")
	maxClients := flag.Int("maxClients", 10, "Maximum number of clients")
	oramKeyFile := flag.String("oramKey", "oram.key", "Path to the ORAM key file")
	accessControlKeyFile := flag.String("accessControlKey", "accessControl.key", "Path to the access control key file")
	accessControlDir := flag.String("accessControlDir", "access_control", "Directory for access control configuration files")
	single := flag.Bool("single", false, "Store configuration for a single client (for testing purposes)")
	compress := flag.Bool("compress", true, "Compress the initial data by using the same headers and data to initialize all blocks")
	flag.Parse()
	//numCPU := runtime.NumCPU()

	conf := &config.ORAMConfig{
		DbSize:     1 << *db, // DB size in bytes
		BlockSize:  1 << *bs, // Block size in bytes
		BucketSize: *z,       // Bucket size

		MaxClients: *maxClients, // Maximum number of clients

		TreeHeight: 0,
	}
	conf.ComputeTreeSize()                                                                                      // Number of blocks in the database
	conf.TreeHeight = int(math.Log2(float64(conf.DbSize) / float64(conf.BlockSize) / float64(conf.BucketSize))) //root counts as treeheight 1
	log.Info().Msgf("Path ORAM configuration: DB size: %d bytes, Block size: %d bytes, Bucket size: %d, Tree height: %d",
		conf.DbSize,
		conf.BlockSize,
		conf.BucketSize,
		conf.TreeHeight,
	)

	log.Info().Msgf("Maximum number of clients: %d", *maxClients)

	lenPathStash := conf.TreeHeight * conf.BucketSize * 2
	var c mycircuits.ValidPathEvict
	c.C = make([]mycircuits.PathORAMBlock, lenPathStash)
	c.D = make([]mycircuits.PathORAMBlock, lenPathStash)
	c.HC = make([]mycircuits.ElgamalCiphertext, lenPathStash)
	c.HD = make([]mycircuits.ElgamalCiphertext, lenPathStash)
	c.MkPath = make([]frontend.Variable, 1+int(math.Ceil(math.Log2(float64(conf.MaxClients)))))
	c.P = make([]frontend.Variable, lenPathStash)
	c.Z = conf.BucketSize
	c.TreeHeight = conf.TreeHeight
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &c)
	if err != nil {
		panic(fmt.Errorf("failed to compile circuit: %w", err))
	}
	pk, vk, err := groth16.Setup(ccs)
	if err != nil {
		panic(fmt.Errorf("failed to setup circuit: %w", err))
	}

	zkConfig := &config.ZKConfig{
		CCS: &ccs,
		PK:  &pk,
		VK:  &vk,
	}
	if err := zkConfig.WriteToFiles(*pkFile, *vkFile, *ccsFile); err != nil {
		log.Fatal().Err(err).Msg("Failed to write zkSNARK configuration files")
	}

	owner := &owner.Owner{}
	if err := owner.InitOwner(conf, zkConfig, nil); err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize owner")
	}
	log.Info().Msgf("Intializing server with configuration: %v", conf)
	initialDb, initialStash := owner.GenerateInitialData(owner.Config)
	log.Info().Msgf("Generated intial data")
	starterFileHandle, err := os.Create(*starterFile)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create starter file")
	}
	defer starterFileHandle.Close()
	if *compress {
		for i := 1; i < len(initialDb); i++ {
			initialDb[i].Inner = nil
		}
		for i := 1; i < len(initialStash); i++ {
			initialStash[i].Inner = nil
		}
	}

	buf := bufio.NewWriter(starterFileHandle)
	enc := gob.NewEncoder(buf)
	totalBlocks := len(initialDb)
	progressStep := totalBlocks / 100
	if progressStep == 0 {
		progressStep = 1
	}
	fmt.Printf("Encoding %d initial database blocks:\n", totalBlocks)
	for i, block := range initialDb {
		if err := enc.Encode(block); err != nil {
			log.Fatal().Err(err).Msgf("Failed to encode initial database block %d", i)
		}
		if (i+1)%progressStep == 0 || i == totalBlocks-1 {
			percent := float64(i+1) * 100.0 / float64(totalBlocks)
			fmt.Printf("\rProgress: %6.2f%%", percent)
		}
	}
	if err := enc.Encode(initialStash); err != nil {
		log.Fatal().Err(err).Msg("Failed to encode initial stash")
	}
	log.Info().Msgf("Initial data generated and written to %s", *starterFile)

	accessControlKeyFileHandle, err := os.Create(*accessControlKeyFile)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create access control key file")
	}
	defer accessControlKeyFileHandle.Close()
	buf = bufio.NewWriter(accessControlKeyFileHandle)
	enc = gob.NewEncoder(buf)
	if err := enc.Encode(owner.AccessKey); err != nil {
		log.Fatal().Err(err).Msg("Failed to encode access control key")
	}

	if err := buf.Flush(); err != nil {
		log.Fatal().Err(err).Msg("Failed to flush access control key file buffer")
	}
	log.Info().Msgf("Access control key generated and written to %s", *accessControlKeyFile)
	oramKeyFileHandle, err := os.Create(*oramKeyFile)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to create ORAM key file")
	}
	defer oramKeyFileHandle.Close()
	buf = bufio.NewWriter(oramKeyFileHandle)
	enc = gob.NewEncoder(buf)
	if err := enc.Encode(owner.X.Bytes()); err != nil {
		log.Fatal().Err(err).Msg("Failed to encode ORAM key")
	}
	if err := buf.Flush(); err != nil {
		log.Fatal().Err(err).Msg("Failed to flush ORAM key file buffer")
	}

	//create the AccessControl directory if it does not exist
	if err := os.MkdirAll(*accessControlDir, 0755); err != nil {
		log.Fatal().Err(err).Msgf("Failed to create AccessControl directory %s", *accessControlDir)
	}

	oramKeyFileHandle, err = os.Create(*configFile)
	if err != nil {
		log.Fatal().Err(err).Msgf("Failed to open ORAM key file %s", *oramKeyFile)
	}
	defer oramKeyFileHandle.Close()
	buf = bufio.NewWriter(oramKeyFileHandle)
	jsonBytes, err := conf.ToJSON()
	if err != nil {
		log.Fatal().Err(err).Msgf("Failed to marshal ORAM config to JSON")
	}
	buf.Write(jsonBytes)
	if err := buf.Flush(); err != nil {
		log.Fatal().Err(err).Msgf("Failed to flush ORAM key file %s", *oramKeyFile)
	}

	broadcastSystemFileHandle, err := os.Create(*broadcastSystemFile)
	if err != nil {
		log.Fatal().Err(err).Msgf("Failed to create broadcast system file %s", *broadcastSystemFile)
	}
	defer broadcastSystemFileHandle.Close()
	buf = bufio.NewWriter(broadcastSystemFileHandle)
	enc = gob.NewEncoder(buf)
	if err := enc.Encode(owner.Sys); err != nil {
		log.Fatal().Err(err).Msgf("Failed to encode broadcast system parameters in file %s", *broadcastSystemFile)
	}
	if err := enc.Encode((*owner.Signer).Bytes()); err != nil {
		log.Fatal().Err(err).Msgf("Failed to encode owner system signer in file %s", *broadcastSystemFile)
	}
	if err := buf.Flush(); err != nil {
		log.Fatal().Err(err).Msgf("Failed to flush broadcast system file %s", *broadcastSystemFile)
	}
	if *single {
		*maxClients = 2 // test setup where only one client will be used (aside from the owner)
	}
	for i := range *maxClients {
		accessConfig := &config.PersonalConfig{
			PK: owner.ACConfig.PK,
			Di: owner.Sys.Di[i],

			IdToken: owner.Signatures[i],
		}
		os.Create(fmt.Sprintf("%s/access_%d.gob", *accessControlDir, i))
		accessFileHandle, err := os.Create(fmt.Sprintf("%s/access_%d.gob", *accessControlDir, i))
		if err != nil {
			log.Fatal().Err(err).Msgf("Failed to create access config file for client %d", i)
		}
		defer accessFileHandle.Close()
		buf = bufio.NewWriter(accessFileHandle)
		enc = gob.NewEncoder(buf)
		if err := enc.Encode(accessConfig); err != nil {
			log.Fatal().Err(err).Msgf("Failed to encode access config for client %d", i)
		}
		if err := buf.Flush(); err != nil {
			log.Fatal().Err(err).Msgf("Failed to flush access config file for client %d", i)
		}

	}

}
