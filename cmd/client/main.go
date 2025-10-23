package main

import (
	"encoding/gob"
	"flag"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"time"

	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/client"
	"github.com/dadantas/go_proof/oram/path/server"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func readAddr(conf config.ORAMConfig) int {
	var addr int
	fmt.Println("Enter address (0 to", conf.N-1, "):")
	fmt.Scanln(&addr)
	if addr < 0 || addr >= conf.N {
		fmt.Println("Invalid address. Please try again.")
		return readAddr(conf)
	}
	return addr
}
func main() {
	configFile := flag.String("config", "oram_config.json", "Path to the ORAM configuration file")
	pkFile := flag.String("pk", "evict.pk", "Path to the zksnark proving key file")
	vkFile := flag.String("vk", "evict.vk", "Path to the zksnark verification key file")
	oramKeyFile := flag.String("oramKey", "oram.key", "Path to the ORAM key file")
	accessControlKeyFile := flag.String("accessControlKey", "accessControl.key", "Path to the access control key file")
	accessConfigFile := flag.String("access_control", "", "Path to the access control configuration file")

	ccsFile := flag.String("ccs", "evict.ccs", "Path to the zksnark circuit file")
	ip := flag.String("ip", "localhost", "IP address for the server")
	port := flag.Int("port", 12345, "Port for the server")
	//mandatory id arg
	id := flag.Int("id", -1, "Client ID (must be unique for each client)")
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	auto := flag.Int("auto", 0, "Number of auto operations to perform (0 for manual mode) assumes read/write 0..i")
	flag.Parse()
	if *accessConfigFile == "" {
		*accessConfigFile = fmt.Sprintf("access_control/access_%d.gob", *id)
	}

	if *id <= 0 {
		panic("Client ID must be a non-negative integer greater than 0")
	}
	if *log_enable {
		// Create a timestamped filename
		timestamp := time.Now().Format("2006-01-02_15-04-05") // Go's weird time layout
		filename := fmt.Sprintf("%s/vporam_%d_%s.log", *log_path, *id, timestamp)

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

	accessConfigFileHandle, err := os.Open(*accessConfigFile)
	if err != nil {
		panic(err)
	}
	defer accessConfigFileHandle.Close()
	var accessConfig config.PersonalConfig
	if err := gob.NewDecoder(accessConfigFileHandle).Decode(&accessConfig); err != nil {
		panic(err)
	}

	var srv server.ServerInterface = server.NewNetworkServer(fmt.Sprintf("%s:%d", *ip, *port))

	rng := rand.New(rand.NewSource(0)) // Use a fixed seed for reproducibility
	client := &client.Client{}
	client.Init(*id, conf, zkConfig, &accessConfig, srv, accessControlKeyBytes, *okey)
	clientId := client.Id

	for {
		var choice int
		if *auto > 0 {
			choice = 3 // Auto mode
			fmt.Printf("Auto mode enabled with %d operations\n", *auto)
		} else {
			// Print the menu
			fmt.Println("Choose an action:")
			fmt.Println("1. Read")
			fmt.Println("2. Write")
			fmt.Println("3. Auto")
			fmt.Println("4. Exit")
			fmt.Scanln(&choice)
		}
		if choice == 4 {
			fmt.Println("Exiting...")
			return
		}

		switch choice {
		case 1: // ReadConn = conn
			addr := readAddr(*conf)
			log.Info().Msgf("Client %d is reading from address %d", clientId, addr)
			data, err := client.Access(addr, nil)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to read from address %d for client %d", addr, clientId)
				continue
			}
			log.Info().Msgf("Client %d read data from address %d: %x", clientId, addr, data)
		case 2: // Write
			addr := readAddr(*conf)
			data := make([]byte, conf.BlockSize)
			rng.Read(data) // Generate random data to write
			prevData, err := client.Access(addr, data)
			if err != nil {
				log.Error().Err(err).Msgf("Failed to write to address %d for client %d", addr, clientId)
				continue
			}
			log.Info().Msgf("Client %d wrote data to address %d, previous data was: %x", clientId, addr, prevData)
		case 3: // Auto
			var numOps int
			if *auto > 0 {
				numOps = *auto
			} else {

				fmt.Println("Enter number of operations to perform:")
				fmt.Scanln(&numOps)
			}

			for i := 0; i < numOps; i++ {
				isWrite := rng.Intn(2) == 0 // Randomly choose between read and write
				var data []byte
				if isWrite {
					data = make([]byte, conf.BlockSize)
					rng.Read(data) // Generate random data to write
				} else {
					data = nil // No data needed for read operation
				}
				addr := rng.Intn(*auto)
				log.Info().Msgf("Client %d is performing %s on address %d", clientId, map[bool]string{true: "write", false: "read"}[isWrite], addr)
				prevData, err := client.Access(addr, data)
				if err != nil {
					log.Error().Err(err).Msgf("Failed to %s to address %d for client %d", map[bool]string{true: "write", false: "read"}[isWrite], addr, clientId)
					continue
				}
				if isWrite {
					log.Info().Msgf("Client %d wrote data to address %d, previous data was: %x", clientId, addr, prevData)
				} else {
					log.Info().Msgf("Client %d read data from address %d: %x", clientId, addr, prevData)
				}
				client.WaitAccessFinished()
			}
			if *auto > 0 {
				fmt.Printf("Completed %d auto operations for client %d\n", numOps, clientId)
				client.WaitAccessFinished() // Wait for all access operations to finish
				return
			}

		default:
			fmt.Println("Invalid choice. Please try again.")
		}
	}
}
