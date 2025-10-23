package main

import (
	"encoding/gob"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards/eddsa"
	"github.com/consensys/gnark-crypto/signature"
	"github.com/dadantas/go_proof/mycrypto/bgw"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/owner"
	"github.com/dadantas/go_proof/oram/path/server"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func change_perm(owner *owner.Owner, clientId, addr int, read, write bool) {
	err := owner.UpdateAccessControl(clientId, addr, read, write)
	if err != nil {
		log.Error().Err(err).Msgf("Failed to update access control for client %d at address %d", clientId, addr)
	}
}

func main() {
	configFile := flag.String("config", "oram_config.json", "Path to the ORAM configuration file")
	pkFile := flag.String("pk", "evict.pk", "Path to the zksnark proving key file")
	vkFile := flag.String("vk", "evict.vk", "Path to the zksnark verification key file")
	oramKeyFile := flag.String("oramKey", "oram.key", "Path to the ORAM key file")
	broadcastSystemFile := flag.String("broadcastSystem", "broadcast_system.gob", "Path to the broadcast system file")
	accessControlKeyFile := flag.String("accessControlKey", "accessControl.key", "Path to the access control key file")
	ccsFile := flag.String("ccs", "evict.ccs", "Path to the zksnark circuit file")
	accessConfigFile := flag.String("access_control", "", "Path to the access control configuration file")
	ip := flag.String("ip", "localhost", "IP address for the server")
	port := flag.Int("port", 12345, "Port for the server")
	//mandatory id arg
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	auto_perm := flag.Int("auto", 0, "Number of permission changes to perform (0 for manual mode)")
	spread := flag.Bool("spread", false, "Enable spread mode for permission changes, if false only client 0 gets permissions")

	flag.Parse()
	if *accessConfigFile == "" {
		*accessConfigFile = fmt.Sprintf("access_control/access_0.gob")
	}
	if *log_enable {
		// Create a timestamped filename
		timestamp := time.Now().Format("2006-01-02_15-04-05") // Go's weird time layout
		filename := fmt.Sprintf("%s/vporam_owner_%s.log", *log_path, timestamp)

		// Open a new log file (create/truncate, not append)
		runLogFile, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0664)
		if err != nil {
			panic(err)
		}
		defer runLogFile.Close()

		// Set zerolog to write only to file (no stdout)
		log.Logger = zerolog.New(runLogFile).With().Timestamp().Logger()
	}
	//numCPU := runtime.NumCPU()

	conf := &config.ORAMConfig{}
	confFileHandle, err := os.Open(*configFile)
	if err == nil {
		defer confFileHandle.Close()
		jsonBytes, err := os.ReadFile(*configFile)
		if err != nil {
			panic(fmt.Errorf("failed to read ORAM configuration file: %w", err))
		}
		conf.FromJSON(jsonBytes)
	} else {
		panic(fmt.Errorf("failed to open ORAM configuration file: %w", err))
	}
	conf.ComputeTreeSize()
	log.Info().Int("db_size", conf.DbSize).
		Int("block_size", conf.BlockSize).
		Int("bucket_size", conf.BucketSize).
		Int("tree_height", conf.TreeHeight).
		Int("num_blocks", conf.N).
		Int("max_clients", conf.MaxClients).
		Msg("ORAM configuration loaded")

	zkConfig := &config.ZKConfig{}
	zkConfig.ReadFromFiles(*pkFile, *vkFile, *ccsFile)

	oramKeyFileHandle, err := os.Open(*oramKeyFile)
	if err != nil {
		panic(err)
	}
	defer oramKeyFileHandle.Close()
	accessControlKeyFileHandle, err := os.Open(*accessControlKeyFile)
	if err != nil {
		panic(err)
	}
	defer accessControlKeyFileHandle.Close()

	decoder := gob.NewDecoder(oramKeyFileHandle)
	var oramKeyBytes []byte
	if err := decoder.Decode(&oramKeyBytes); err != nil {
		panic(err)
	}
	decoder = gob.NewDecoder(accessControlKeyFileHandle)
	var accessControlKeyBytes []byte
	if err := decoder.Decode(&accessControlKeyBytes); err != nil {
		panic(err)
	}

	okey := &big.Int{}
	okey.SetBytes(oramKeyBytes)

	sys := &bgw.BGWSystem{}
	sys.PK = &bgw.PublicKey{}

	broadcastSystemFileHandle, err := os.Open(*broadcastSystemFile)
	if err != nil {
		panic(fmt.Errorf("failed to open broadcast system file: %w", err))
	}
	decoder = gob.NewDecoder(broadcastSystemFileHandle)
	if err := decoder.Decode(sys); err != nil {
		panic(fmt.Errorf("failed to decode broadcast public key: %w", err))
	}
	var signerBytes []byte
	if err := decoder.Decode(&signerBytes); err != nil {
		panic(fmt.Errorf("failed to decode broadcast system signer: %w", err))
	}
	accessConfigFileHandle, err := os.Open(*accessConfigFile)
	if err != nil {
		panic(err)
	}
	defer accessConfigFileHandle.Close()
	var accessConfig config.PersonalConfig
	if err := gob.NewDecoder(accessConfigFileHandle).Decode(&accessConfig); err != nil {
		panic(err)
	}

	rng := rand.New(rand.NewSource(0)) // Use a fixed seed for reproducibility
	owner := &owner.Owner{}
	owner.InitFrom(sys, &accessConfig, conf, zkConfig, nil, accessControlKeyBytes, okey)
	owner.Server = server.NewNetworkServer(fmt.Sprintf("%s:%d", *ip, *port))

	signer := (func() signature.Signer {
		signer := eddsa.PrivateKey{}
		signer.SetBytes(signerBytes)
		return &signer
	})()
	owner.Signer = &signer

	numOps := 0
	if *auto_perm > 0 {
		numOps = *auto_perm
		fmt.Printf("Auto mode enabled with %d operations\n", numOps)
		toChange := 2
		if *spread {
			toChange = conf.MaxClients
		}
		for i := 1; i < toChange; i++ {
			for j := 0; j < numOps; j++ {
				clientId := i
				addr := j
				fmt.Printf("Changing permissions for client %d at address %d: read=%t, write=%t\n", clientId, addr, true, true)
				change_perm(owner, clientId, addr, true, true)
				owner.WaitAccessFinished()
			}
		}

		return
	}
	for {
		var choice int
		var addr int

		// Print the menu
		fmt.Println("Choose an action:")
		fmt.Println("1. Read")
		fmt.Println("2. Write")
		fmt.Println("3. Change access control")
		fmt.Println("4. Exit")
		fmt.Scanln(&choice)

		fmt.Println("Enter address (0 to", conf.N-1, "):")
		fmt.Scanln(&addr)
		if addr < 0 || addr >= conf.N {
			fmt.Println("Invalid address. Please try again.")
			continue
		}

		if choice == 4 {
			fmt.Println("Exiting...")
			return
		}

		switch choice {
		case 1: // Read
			data, err := owner.Access(addr, nil)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to read from address %d", addr)
				continue
			}
			log.Info().Int("address", addr).
				Bytes("data", data).
				Msg("Data read successfully")
		case 2: // Write
			log.Debug().Msgf("writing to address %d", addr)
			data := make([]byte, conf.BlockSize)
			rng.Read(data) // Generate random data to write
			prevData, err := owner.Access(addr, data)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to write to address %d", addr)
				continue
			}
			log.Info().Int("address", addr).
				Bytes("data", data).
				Bytes("previousData", prevData).
				Msg("Data written successfully")
			log.Debug().Msgf("wrote data to address %d, previous data was: %x", addr, prevData)
		case 3: // Change write access control
			var clientId int
			fmt.Println("Enter client ID (1 to", conf.MaxClients-1, "):")
			fmt.Scanln(&clientId)
			if clientId <= 0 || clientId >= conf.MaxClients {
				fmt.Println("Invalid client ID. Please try again.")
				continue
			}
			log.Info().Msgf("changing access control for address %d", addr)
			var writeAccess bool
			fmt.Printf("Enter read access (true/false): ")
			var readAccess bool
			fmt.Scanln(&readAccess)

			fmt.Print("Enter write access (true/false): ")
			fmt.Scanln(&writeAccess)
			change_perm(owner, clientId, addr, readAccess, writeAccess)

		default:
			fmt.Println("Invalid choice. Please try again.")
		}
	}
}
