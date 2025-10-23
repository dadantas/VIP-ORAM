package main

import (
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"time"

	crand "crypto/rand"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test/unsafekzg"
	"github.com/dadantas/go_proof/mycrypto"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func main() {

	db := flag.Int("db", 30, "Exponent of 2 for DB size (ex. 30 means 2^30 1GB)")
	bs := flag.Int("b", 12, "Block size in 2^exp")
	z := flag.Int("z", 4, "Bucket size")
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	usePlonk := flag.Bool("plonk", false, "Use Plonk instead of Groth16")
	flag.Parse()
	if *log_enable {
		// Create a timestamped filename
		timestamp := time.Now().Format("2006-01-02_15-04-05") // Go's weird time layout
		filename := fmt.Sprintf("%s/shuffle_%s.log", *log_path, timestamp)

		// Open a new log file (create/truncate, not append)
		runLogFile, err := os.OpenFile(filename, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0664)
		if err != nil {
			panic(err)
		}
		defer runLogFile.Close()

		// Set zerolog to write only to file (no stdout)
		log.Logger = zerolog.New(runLogFile).With().Timestamp().Logger()
	}

	sim := &oram_utils.Simulation{} //initialize simulation
	sim.Client = 0                  //client id

	sim.DbSize = 1 << *db //DB size in bytes
	sim.BlockSize = 1 << *bs
	sim.BucketSize = *z
	x, Y := mycrypto.GenKeyPair()
	sim.X = *x
	sim.Y = *Y
	sim.TreeHeight = int(math.Ceil(math.Log2(float64(sim.DbSize) / float64(sim.BlockSize) / float64(sim.BucketSize))))
	sim.N = sim.TreeHeight * sim.BucketSize * 2 //number of blocks in the path ORAM
	key := make([]byte, 32)
	crand.Read(key)
	log.Info().Int("db_size", sim.DbSize).
		Int("block_size", sim.BlockSize).
		Int("bucket_size", sim.BucketSize).
		Int("tree_height", sim.TreeHeight).
		Int("num_blocks", sim.N).
		Int("max_clients", sim.MaxClients).
		Msg("ORAM configuration loaded")
	if *usePlonk {
		log.Info().Str("zk", "plonk").Msg("ZK configuration loaded")
	} else {
		log.Info().Str("zk", "groth16").Msg("ZK configuration loaded")
	}
	//ZK-Setup
	var c mycircuits.ShuffleCorrectnessOnly
	c.C = make([]mycircuits.ElgamalCiphertext, sim.N)
	c.D = make([]mycircuits.ElgamalCiphertext, sim.N)
	c.P = make([]frontend.Variable, sim.N)

	var ccs constraint.ConstraintSystem
	var err error
	if *usePlonk {
		ccs, err = frontend.Compile(ecc.BLS12_381.ScalarField(), scs.NewBuilder, &c)
	} else {
		ccs, err = frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &c)
	}
	if err != nil {
		panic(err)
	} else {
		fmt.Println("compiled")
	}
	var ppk plonk.ProvingKey
	var pvk plonk.VerifyingKey
	var pk groth16.ProvingKey
	var vk groth16.VerifyingKey
	if *usePlonk {
		srs, srsLagrange, err := unsafekzg.NewSRS(ccs, unsafekzg.WithFSCache())
		if err != nil {
			panic(err)
		}
		ppk, pvk, err = plonk.Setup(ccs, srs, srsLagrange)
		if err != nil {
			panic(err)
		} else {
			fmt.Println("setup")
		}
	} else {
		pk, vk, err = groth16.Setup(ccs)
		if err != nil {
			panic(err)
		} else {
			fmt.Println("setup")
		}
	}
	//random B bytes

	//PATH ORAM SIMULATION
	prev := make([]mycrypto.ElGamalCiphertext, sim.N)
	new := make([]mycrypto.ElGamalCiphertext, sim.N)
	perm := rand.Perm(sim.N)

	for i := range prev {
		b2 := make([]byte, 16)
		crand.Read(b2)
		prev[i] = mycrypto.FullElGamalEnc(b2, &sim.Y)[0]
	}
	for i := range new {
		new[i] = *mycrypto.ElgamalRerand(&prev[perm[i]], &sim.Y, utils.RandScalar())
	}

	//PROOF GENERATION
	assignment := mycircuits.ShuffleCorrectnessOnly{
		X: sim.X,
		C: make([]mycircuits.ElgamalCiphertext, sim.N),
		D: make([]mycircuits.ElgamalCiphertext, sim.N),
		P: make([]frontend.Variable, sim.N),
	}
	for i := range sim.N {
		assignment.C[i] = prev[i].ToCircuit()
		assignment.D[i] = new[i].ToCircuit()
		assignment.P[i] = frontend.Variable(perm[i])
	}
	start := time.Now()
	witness, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
	if err != nil {
		panic(err)
	} else {
		fmt.Println("Ok witness")
	}
	var pprof plonk.Proof
	var proof groth16.Proof
	if *usePlonk {
		pprof, err = plonk.Prove(ccs, ppk, witness)
		utils.LogTime(start, "proof_generation", fmt.Sprintf("Proof generation for client %d", sim.Client))
		if err != nil {
			panic(err)
		} else {
			fmt.Println("proof")
		}
	} else {
		proof, err = groth16.Prove(ccs, pk, witness)
		utils.LogTime(start, "proof_generation", fmt.Sprintf("Proof generation for client %d", sim.Client))
		if err != nil {
			panic(err)
		} else {
			fmt.Println("proof")
		}
	}
	fmt.Printf("Time taken to generate proof: %v\n", time.Since(start))

	publicWitness, err := witness.Public()
	if err != nil {
		panic(err)
	} else {
		fmt.Println("public witness")
	}
	start = time.Now()
	if *usePlonk {
		err = plonk.Verify(pprof, pvk, publicWitness)
		utils.LogTime(start, "proof_verification", fmt.Sprintf("Proof verification for client %d", sim.Client))
		if err != nil {
			panic(err)
		} else {
			fmt.Println("verify")
		}
	} else {
		err = groth16.Verify(proof, vk, publicWitness)
		utils.LogTime(start, "proof_verification", fmt.Sprintf("Proof verification for client %d", sim.Client))
		if err != nil {
			panic(err)
		} else {
			fmt.Println("verify")
		}
	}

}
