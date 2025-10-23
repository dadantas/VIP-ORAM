package main

import (
	"bufio"
	"bytes"
	"encoding/gob"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/server"
	"github.com/dadantas/go_proof/oram/requests"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func StartServer(addr string, oramServer *server.Server) error {

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()

	fmt.Printf("Server listening on %s\n", addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		decoder := gob.NewDecoder(conn)
		encoder := gob.NewEncoder(conn)
		log.Info().Str("client_address", conn.RemoteAddr().String()).Msg("Client connected")

		handleClient(conn, encoder, decoder, oramServer)
		conn.Close() // Only one client at a time
	}
}

func handleClient(conn net.Conn, encoder *gob.Encoder, decoder *gob.Decoder, oramServer *server.Server) {
	var req requests.Request
	if err := decoder.Decode(&req); err != nil {
		return
	}
	payloadReader := bytes.NewReader(req.Payload)
	payloadDecoder := gob.NewDecoder(payloadReader)
	log.Info().
		Str("request_type", req.Type).
		Msg("Received request from client")
	var resp requests.Response
	switch req.Type {
	case "GetPM":
		var cResets int
		if err := payloadDecoder.Decode(&cResets); err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
			encoder.Encode(resp)
			return
		}
		pm, nonce, resets, err := oramServer.GetPM(cResets)
		if err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
		} else {
			buf := new(bytes.Buffer)
			enc := gob.NewEncoder(buf)
			pmMsg := requests.PM{
				PM:     pm,
				Resets: resets,
				Nonce:  nonce,
			}
			if err := enc.Encode(pmMsg); err != nil {
				resp = requests.Response{Success: false, Error: err.Error()}
			} else {
				resp = requests.Response{Success: true, Payload: buf.Bytes()}
			}
		}
		encoder.Encode(resp)

		handleClient(conn, encoder, decoder, oramServer) // Handle next request
	case "Read":

		var leaf int
		if err := payloadDecoder.Decode(&leaf); err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
			encoder.Encode(resp)

			break
		}
		path, stash, err := oramServer.Read(leaf)
		if err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
		} else {
			pathStash := requests.PathStash{
				Path:  path,
				Stash: stash,
			}
			buf := new(bytes.Buffer)
			enc := gob.NewEncoder(buf)
			if err := enc.Encode(pathStash); err != nil {
				resp = requests.Response{Success: false, Error: err.Error()}
			} else {
				resp = requests.Response{Success: true, Payload: buf.Bytes()}
			}
		}
		encoder.Encode(resp)
		handleClient(conn, encoder, decoder, oramServer) // Handle next request which should be a write
	case "Write":

		var dbUpdate requests.DBUpdate
		if err := payloadDecoder.Decode(&dbUpdate); err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
			encoder.Encode(resp)

			break
		}
		proof := groth16.NewProof(ecc.BLS12_381)
		if len(dbUpdate.Proof) > 0 {
			if len(dbUpdate.Proof) == 0 {
				resp = requests.Response{Success: false, Error: "Proof is required for non owner"}
				encoder.Encode(resp)
				break
			}
			proofReader := bytes.NewReader(dbUpdate.Proof)

			_, err := groth16.Proof.ReadFrom(proof, proofReader)
			if err != nil {
				resp = requests.Response{Success: false, Error: err.Error()}
				encoder.Encode(resp)
				break
			}
		} else {
			proof = nil
		}
		if err := oramServer.Write(dbUpdate.PathStash.Path, dbUpdate.PathStash.Stash, dbUpdate.PMupdate, &proof); err != nil {
			resp = requests.Response{Success: false, Error: err.Error()}
		} else {
			resp = requests.Response{Success: true}
		}
		encoder.Encode(resp)

	}
}

func main() {
	vkFile := flag.String("vk", "evict.vk", "Path to the zksnark verification key file")
	configFile := flag.String("config", "oram_config.json", "Path to the ORAM configuration file")
	starterFile := flag.String("starter", "starter.bin", "Path to the starter file")
	port := flag.Int("port", 12345, "Port for the server")
	ccsFile := flag.String("ccs", "evict.ccs", "Path to the zksnark circuit file")
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	timeout := flag.Int("t", 30, "Timeout in seconds for client operations")
	compress := flag.Bool("compress", true, "Initial data is compressed only first block has data")
	flag.Parse()
	//numCPU := runtime.NumCPU()
	if *log_enable {
		// Create a timestamped filename
		timestamp := time.Now().Format("2006-01-02_15-04-05") // Go's weird time layout
		filename := fmt.Sprintf("%s/vporam_server_%s.log", *log_path, timestamp)

		// Open a new log file (create/truncate, not append)
		runLogFile, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0664)
		if err != nil {
			panic(err)
		}
		defer runLogFile.Close()

		// Set zerolog to write only to file (no stdout)
		log.Logger = zerolog.New(runLogFile).With().Timestamp().Logger()
	}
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
	conf.ComputeTreeSize() // Number of blocks in the database
	log.Info().Int("db_size", conf.DbSize).
		Int("block_size", conf.BlockSize).
		Int("bucket_size", conf.BucketSize).
		Int("tree_height", conf.TreeHeight).
		Int("num_blocks", conf.N).
		Int("max_clients", conf.MaxClients).
		Msg("ORAM configuration loaded")
	zkConfig := &config.ZKConfig{}
	zkConfig.ReadFromFiles("", *vkFile, *ccsFile)

	server := &server.Server{}
	server.Init(conf, zkConfig)
	server.Timeout = time.Duration(*timeout) * time.Second

	starterFileHandle, err := os.Open(*starterFile)
	if err != nil {
		panic(fmt.Errorf("failed to open starter file: %w", err))
	}
	defer starterFileHandle.Close()
	buf := bufio.NewReader(starterFileHandle)
	initialDb := make([]oram_utils.PathBlock, conf.N)
	decoder := gob.NewDecoder(buf)
	fmt.Printf("Loading initialDb (%d blocks):\n", conf.N)
	progressStep := conf.N / 100
	if progressStep == 0 {
		progressStep = 1
	}
	for i := 0; i < conf.N; i++ {
		var block oram_utils.PathBlock
		if err := decoder.Decode(&block); err != nil {
			panic(fmt.Errorf("failed to decode starter file: %w", err))
		}
		initialDb[i] = block
		if i%progressStep == 0 || i == conf.N-1 {
			percent := float64(i+1) * 100.0 / float64(conf.N)
			fmt.Printf("\rProgress: %6.2f%%", percent)
		}
	}

	fmt.Println("\ninitialDb loaded.")
	var initialStash []oram_utils.PathBlock
	if err := decoder.Decode(&initialStash); err != nil {
		panic(fmt.Errorf("failed to decode starter file: %w", err))
	}
	if *compress {
		copyInner := func(dest, src *oram_utils.PathBlock) {
			if src.Inner != nil {
				dest.Inner = new(access.InnerBlock)
				*dest.Inner = access.InnerBlock{
					Data:        make([]mycrypto.ElGamalCiphertext, len(src.Inner.Data)),
					ReadHeader:  make([]mycrypto.ElGamalCiphertext, len(src.Inner.ReadHeader)),
					WriteHeader: make([]mycrypto.ElGamalCiphertext, len(src.Inner.WriteHeader)),
				}
				copy(dest.Inner.Data, src.Inner.Data)
				copy(dest.Inner.ReadHeader, src.Inner.ReadHeader)
				copy(dest.Inner.WriteHeader, src.Inner.WriteHeader)
			}
		}
		for i := 1; i < len(initialDb); i++ {
			copyInner(&initialDb[i], &initialDb[0])
		}
		for i := 1; i < len(initialStash); i++ {
			copyInner(&initialStash[i], &initialStash[0])
		}
	}
	if err := server.SetInitialData(initialDb, initialStash); err != nil {
		panic(fmt.Errorf("failed to set initial data: %w", err))
	}
	fmt.Printf("Initial data loaded from %s\n", *starterFile)

	addr := fmt.Sprintf("0.0.0.0:%d", *port)
	fmt.Printf("Server started on %s with initial data from %s\n", addr, *starterFile)

	if err := StartServer(addr, server); err != nil {
		panic(err)
	}

}
