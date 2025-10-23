package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"time"

	crand "crypto/rand"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/client"
	"github.com/dadantas/go_proof/oram/path/owner"
	"github.com/dadantas/go_proof/oram/path/server"
	"github.com/dadantas/go_proof/zk/mycircuits"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func SetupZK(conf *config.ORAMConfig) (*config.ZKConfig, error) {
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
	return zkConfig, nil
}

func main() {

	db := flag.Int("db", 30, "Exponent of 2 for DB size (ex. 30 means 2^30 1GB)")
	bs := flag.Int("b", 12, "Block size in 2^exp")
	z := flag.Int("z", 4, "Bucket size")
	maxClients := flag.Int("maxClients", 10, "Maximum number of clients")
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	timeout := flag.Int("t", 30, "Timeout in seconds for client operations")
	flag.Parse()
	//numCPU := runtime.NumCPU()
	if *log_enable {
		// Create a timestamped filename
		timestamp := time.Now().Format("2006-01-02_15-04-05") // Go's weird time layout
		filename := fmt.Sprintf("%s/vporam_%s.log", *log_path, timestamp)

		// Open a new log file (create/truncate, not append)
		runLogFile, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0664)
		if err != nil {
			panic(err)
		}
		defer runLogFile.Close()

		// Set zerolog to write only to file (no stdout)
		log.Logger = zerolog.New(runLogFile).With().Timestamp().Logger()
	}

	conf := &config.ORAMConfig{
		DbSize:     1 << *db, // DB size in bytes
		BlockSize:  1 << *bs, // Block size in bytes
		BucketSize: *z,       // Bucket size

		MaxClients: *maxClients, // Maximum number of clients

		TreeHeight: 0,
	}

	conf.ComputeTreeSize()
	log.Info().Int("dbSize", conf.DbSize).
		Int("blockSize", conf.BlockSize).
		Int("bucketSize", conf.BucketSize).
		Int("numBlocks", conf.N).
		Int("treeHeight", conf.TreeHeight).
		Msg("ORAM configuration initialized")

	log.Info().Int("maxClients", *maxClients).
		Msg("Maximum number of clients set")

	zkConfig, err := SetupZK(conf)
	if err != nil {
		panic(err)
	}
	oServer := &server.Server{}
	oServer.Init(conf, zkConfig)

	owner := &owner.Owner{}
	err = owner.InitOwner(conf, zkConfig, oServer)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to initialize owner")
	}

	log.Info().Msgf("Intializing server with configuration: %v", conf)
	start := time.Now()
	initialDb, initialStash := owner.GenerateInitialData(owner.Config)
	log.Info().Msgf("Initial data generated in %s", time.Since(start))
	oServer.SetInitialData(initialDb, initialStash)
	oServer.Timeout = time.Duration(*timeout) * time.Second
	log.Info().Msgf("Server initialized successfully with %d blocks and %d stash blocks", conf.N, len(initialStash))

	clients := make([]*client.Client, *maxClients)
	for i := 1; i < *maxClients; i++ {
		clients[i] = &client.Client{}
		readConfig := &config.PersonalConfig{
			PK: owner.ACConfig.PK,
			Di: owner.Sys.Di[i],

			IdToken: owner.Signatures[i],
		}

		err := clients[i].Init(i, conf, zkConfig, readConfig, oServer, owner.AccessKey, owner.X)
		if err != nil {
			log.Fatal().Err(err).Msgf("Failed to initialize client %d", i)
		}
		log.Info().Msgf("Client %d initialized successfully", i)
	}
	clients[0] = &owner.Client
	// start a interactive loop for clients
	for {
		// Print the menu
		fmt.Println("Choose an action:")
		fmt.Println("1. Read")
		fmt.Println("2. Write")
		fmt.Println("3. Change access control")
		fmt.Println("4. Exit")
		var choice int
		fmt.Scanln(&choice)
		if choice == 4 {
			fmt.Println("Exiting...")
			return
		}

		var clientId int
		fmt.Println("Enter client ID (0 to", *maxClients-1, "; 0 is Owner):")
		fmt.Scanln(&clientId)
		if clientId < 0 || clientId >= *maxClients {
			fmt.Println("Invalid client ID. Please try again.")
			continue
		}
		var addr int
		fmt.Println("Enter address (0 to", conf.N-1, "):")
		fmt.Scanln(&addr)
		if addr < 0 || addr >= conf.N {
			fmt.Println("Invalid address. Please try again.")
			continue
		}
		switch choice {
		case 1: // Read

			log.Info().Msgf("Client %d is reading from address %d", clientId, addr)
			data, err := clients[clientId].Access(addr, nil)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to read from address %d for client %d", addr, clientId)
				continue
			}
			log.Info().Msgf("Client %d read data from address %d: %x", clientId, addr, data)
		case 2: // Write
			data := make([]byte, conf.BlockSize)
			crand.Read(data) // Generate random data to write
			log.Info().Msgf("Client %d is writing to address %d", clientId, addr)

			prevData, err := clients[clientId].Access(addr, data)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to write to address %d for client %d", addr, clientId)
				continue
			}
			log.Info().Msgf("Client %d wrote data to address %d, previous data was: %x", clientId, addr, prevData)
		case 3: // Change write access control
			log.Info().Msgf("Client %d is changing access control for address %d", clientId, addr)
			var writeAccess bool
			var readAccess bool
			fmt.Printf("Enter read access (true/false): ")
			fmt.Scanln(&readAccess)
			fmt.Printf("Enter write access (true/false): ")
			fmt.Scanln(&writeAccess)
			err = owner.UpdateAccessControl(clientId, addr, readAccess, writeAccess)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to update access control for at address %d", addr)
				continue
			}
		default:
			fmt.Println("Invalid choice. Please try again.")
		}
	}

}
