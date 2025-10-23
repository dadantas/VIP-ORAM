package main

import (
	"flag"
	"fmt"
	"hash"
	"math"
	"os"
	"runtime"
	"time"

	crand "crypto/rand"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark-crypto/signature/eddsa"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/frontend/cs/scs"
	"github.com/consensys/gnark/test/unsafekzg"
	"github.com/dadantas/go_proof/mycrypto"
	"github.com/dadantas/go_proof/mycrypto/bgw"
	"github.com/dadantas/go_proof/oram/access"
	"github.com/dadantas/go_proof/oram/path/owner"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	parallelmerkletree "github.com/dadantas/go_proof/utils/parallel_merkletree"
	"github.com/dadantas/go_proof/zk/mycircuits"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func main() {

	db := flag.Int("db", 30, "Exponent of 2 for DB size (ex. 30 means 2^30 1GB)")
	bs := flag.Int("b", 12, "Block size in 2^exp")
	z := flag.Int("z", 4, "Bucket size")
	maxClients := flag.Int("mc", 10, "Maximum number of clients")
	log_path := flag.String("lp", "./", "Log path")
	log_enable := flag.Bool("le", true, "Enable logging to file")
	usePlonk := flag.Bool("plonk", false, "Use Plonk instead of Groth16")
	flag.Parse()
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
	sim := &oram_utils.Simulation{} //initialize simulation
	sim.Client = 0                  //client id

	sim.DbSize = 1 << *db //DB size in bytes
	sim.BlockSize = 1 << *bs
	sim.BucketSize = *z
	sim.TreeHeight = int(math.Ceil(math.Log2(float64(sim.DbSize) / float64(sim.BlockSize) / float64(sim.BucketSize))))
	sim.MaxClients = *maxClients
	sim.WorkingLeaf = oram_utils.GenRandLeaf(sim.TreeHeight) //random leaf for the path ORAM
	x, Y := mycrypto.GenKeyPair()
	sim.X = *x
	sim.Y = *Y

	sim.N = sim.TreeHeight * sim.BucketSize * 2 //number of blocks in the path ORAM
	key := make([]byte, 32)
	crand.Read(key)
	println("simulating Path ORAM with ElGamal encryption")
	println("DB size:", sim.DbSize)
	println("Tree Height:", sim.TreeHeight)
	println("Bucket size:", sim.BucketSize)
	println("Block size:", sim.BlockSize)
	println("Number of blocks:", sim.N)
	println("Max clients:", sim.MaxClients)
	log.Info().Int("db_size", sim.DbSize).
		Int("block_size", sim.BlockSize).
		Int("bucket_size", sim.BucketSize).
		Int("tree_height", sim.TreeHeight).
		Int("num_blocks", sim.N).
		Int("max_clients", sim.MaxClients).
		Msg("ORAM configuration loaded")
	boolmap := make([]bool, sim.MaxClients)
	boolmap[sim.Client] = true
	psubset := access.EncryptSubset(utils.BoolToBitmap(boolmap), key, &sim.Y)
	//ZK-Setup
	var c mycircuits.ValidPathEvict
	c.C = make([]mycircuits.PathORAMBlock, sim.N)
	c.D = make([]mycircuits.PathORAMBlock, sim.N)
	c.HC = make([]mycircuits.ElgamalCiphertext, sim.N)
	c.HD = make([]mycircuits.ElgamalCiphertext, sim.N)
	c.P = make([]frontend.Variable, sim.N)
	c.MkPath = make([]frontend.Variable, 1+int(math.Ceil(math.Log2(float64(sim.MaxClients)))))
	c.Z = sim.BucketSize
	c.TreeHeight = sim.TreeHeight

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
	//identifiers
	privateKey, err := eddsa.New(tedwardsId.BLS12_381, crand.Reader)
	if err != nil {
		panic(fmt.Errorf("failed to generate EDDSA key: %v", err))
	}
	tokens := owner.GenerateTokens(&privateKey, sim.MaxClients)
	sim.IdToken = tokens[sim.Client]
	mkleafs := make([][]byte, sim.MaxClients)
	for i := 0; i < sim.MaxClients; i++ {
		if i == sim.Client {
			mkleafs[i] = utils.IntToHashedElem(i)
		} else {
			mkleafs[i] = []byte{}
		}
	}
	root, _ := parallelmerkletree.BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, mkleafs, sim.Client, runtime.NumCPU())

	params, err := bgw.GetParams(sim.MaxClients)
	if err != nil {
		panic(fmt.Errorf("failed to get BGW parameters: %w", err))
	}
	sim.ReadPath = make([]oram_utils.PathBlock, sim.N)
	blockSizeWithIV := sim.BlockSize + 16

	hdrLen := params.HdrBytesLen()

	// Generate zero-encrypted data
	zeroPoint := twistededwards.PointAffine{Y: fr.One()}
	zeroEnc := mycrypto.ElgamalEncrypt(&zeroPoint, &sim.Y, utils.RandScalar())

	emptyBlockData := make([]mycrypto.ElGamalCiphertext, mycrypto.CountPoints(blockSizeWithIV))
	emptyReadHdr := make([]mycrypto.ElGamalCiphertext, mycrypto.CountPoints(hdrLen))
	for i := range emptyBlockData {
		emptyBlockData[i] = *zeroEnc
	}
	for i := range emptyReadHdr {
		emptyReadHdr[i] = *zeroEnc
	}
	emptyReadHdr = append(psubset, emptyReadHdr...)

	r := utils.RandScalar()
	writeheader := []mycrypto.ElGamalCiphertext{*mycrypto.ElgamalEncrypt(mycrypto.HashToCurve(root), &sim.Y, r)}
	writeheader = append(writeheader, psubset...) // Write header with the subset of clients who can write
	// Shuffle block addresses

	assignBlock := func(i, pos, curHeight int) oram_utils.PathBlock {

		addr := i
		leaf := oram_utils.GenRandLeafInPath(sim.TreeHeight, curHeight, sim.WorkingLeaf)
		metadata := oram_utils.GetBlockMetadata(leaf, addr, &sim.Y)
		return oram_utils.PathBlock{Metadata: *metadata, Inner: &access.InnerBlock{ReadHeader: emptyReadHdr, WriteHeader: writeheader, Data: emptyBlockData}}
	}

	// Populate DB with optional parallelism

	for i := range sim.N {
		h := i / sim.BucketSize
		pos := i / sim.BucketSize
		useDummy := i >= sim.N/2 // use dummy blocks for stash
		if useDummy {
			sim.ReadPath[i] = *oram_utils.GetDummyPathBlock(sim.TreeHeight, blockSizeWithIV, mycrypto.CountPoints(hdrLen), &sim.Y)
			sim.ReadPath[i].Inner.ReadHeader = emptyReadHdr
			sim.ReadPath[i].Inner.WriteHeader = writeheader
		} else {
			sim.ReadPath[i] = assignBlock(i, pos, h)
		}
	}
	numCPU := runtime.NumCPU()
	leafs := utils.ParallelMap(sim.ReadPath, func(b oram_utils.PathBlock, i int) int {
		leaf, _ := oram_utils.FromMetadataCiphertext(&b, &sim.X) // Extract the leaf index and address from the block metadata
		return leaf
	}, numCPU)
	//simulate a evict
	sim.Perm = oram_utils.Evict(leafs, sim.WorkingLeaf, sim.TreeHeight, sim.BucketSize)

	for i, v := range sim.Perm {
		if v < len(sim.ReadPath)/2 {
			sim.WriteIndex = i //find a valid position to write ==> is a real block
			break
		}
	}
	newBlock := &oram_utils.PathBlock{}
	newBlock.Metadata = sim.ReadPath[sim.Perm[sim.WriteIndex]].Metadata //copy metadata from read path

	b2 := make([]byte, sim.BlockSize+16)
	crand.Read(b2)
	newBlock.Inner = sim.ReadPath[sim.Perm[sim.WriteIndex]].Inner.RerandBlock(&sim.Y)
	newBlock.Inner.Data = mycrypto.FullElGamalEnc(b2, &sim.Y)
	sim.WritePath = oram_utils.ApplyPermutation(sim.ReadPath, sim.Perm, &sim.Y)

	println("New block written to write path at index", sim.WriteIndex, " or in position", sim.Perm[sim.WriteIndex])
	//if write
	sim.WritePath[sim.WriteIndex] = *newBlock //write the new block to the write path

	//PROOF GENERATION
	start := time.Now()
	mkleafs = make([][]byte, sim.MaxClients)
	for i := 0; i < sim.MaxClients; i++ {
		if i == sim.Client {
			mkleafs[i] = sim.Identifiers[i]
			fmt.Printf("Client %d leaf: %x\n", i, mkleafs[i])
		} else {
			mkleafs[i] = []byte{}
		}
	}
	root, path := parallelmerkletree.BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, mkleafs, sim.Client, runtime.NumCPU())
	fmt.Printf("Time taken to build Merkle tree: %v\n", time.Since(start))

	//assert := test.NewAssert(t)
	fmt.Printf("Root: %x\n", root)
	fmt.Printf("Path: %x\n", path)
	fmt.Println("Path length:", len(path))
	fmt.Println("Estimated size of the path:", 1+int(math.Ceil(math.Log2(float64(sim.MaxClients)))))
	assignment := mycircuits.ValidPathEvict{
		ClientId: sim.Client,

		Nonce: 1,

		X:  sim.X,
		C:  make([]mycircuits.PathORAMBlock, sim.N),
		D:  make([]mycircuits.PathORAMBlock, sim.N),
		P:  make([]frontend.Variable, sim.N),
		HC: make([]mycircuits.ElgamalCiphertext, sim.N),
		HD: make([]mycircuits.ElgamalCiphertext, sim.N),
		L:  sim.WorkingLeaf,
	}
	assignment.Update = sim.WritePath[sim.WriteIndex].Metadata.ToCircuit()
	assignment.IdToken.Assign(tedwardsId.BLS12_381, sim.IdToken)
	assignment.OwnerPub.Assign(tedwardsId.BLS12_381, privateKey.Public().Bytes())
	assignment.Root = root
	assignment.MkPath = make([]frontend.Variable, len(path))
	assignment.OwnerSig.R.X = 1
	assignment.OwnerSig.R.Y = 1
	assignment.OwnerSig.S = 1
	for i := range path {
		assignment.MkPath[i] = path[i]
	}

	// homoToFrontend := func(b oram_utils.PathBlock, i int) [2][2]tedwards.Point {
	// 	hc := utils.HomoHash(b.Data, z_arr)

	// 	res := [2][2]tedwards.Point{
	// 		utils.ElGamalCipherToFrontend(&b.Metadata),
	// 		utils.ElGamalCipherToFrontend(&hc),
	// 	}
	// 	return res
	// }

	// assignment.C = utils.ParallelMap(path_stash, homoToFrontend, 8)
	// assignment.D = utils.ParallelMap(sim.WritePath, homoToFrontend, 8)

	sim.PathsToCircuit(&assignment)
	utils.LogTime(start, "assignment_generation", fmt.Sprintf("Assignment generation for client %d", sim.Client))

	start = time.Now()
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
	start = time.Now()
	if err != nil {
		panic(err)
	} else {
		fmt.Println("public witness")
	}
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
