package oram

import (
	"fmt"
	"math"
	"reflect"
	"testing"

	crand "crypto/rand"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/dadantas/go_proof/oram/config"
	"github.com/dadantas/go_proof/oram/path/client"
	"github.com/dadantas/go_proof/oram/path/owner"
	"github.com/dadantas/go_proof/oram/path/server"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

// SMALL ORAM CONFIGURATION FOR TESTING
var TEST_ORAM_CONFIG = config.ORAMConfig{
	DbSize:     1 << 20, // 1 MB
	BucketSize: 4,       // 4 blocks per bucket
	BlockSize:  1 << 12, // 1024 bytes per block
	N:          1 << 10, // Number of blocks in the database (DbSize / BlockSize)
	MaxClients: 10,      // Maximum number of clients

	TreeHeight: 20 - 2 - 10, // log2(DbSize/BucketSize/BlockSize)
}

func genZkConfig(conf *config.ORAMConfig) (*config.ZKConfig, error) {
	//ZK-Setup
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

func TestRead(t *testing.T) {
	conf := &config.ORAMConfig{
		DbSize:     TEST_ORAM_CONFIG.DbSize,
		TreeHeight: TEST_ORAM_CONFIG.TreeHeight,
		BucketSize: TEST_ORAM_CONFIG.BucketSize,
		BlockSize:  TEST_ORAM_CONFIG.BlockSize,
		MaxClients: TEST_ORAM_CONFIG.MaxClients,
	}
	conf.ComputeTreeSize()

	zkConfig, err := genZkConfig(conf)
	if err != nil {
		t.Fatalf("Failed to generate zkConfig: %v", err)
	}

	server := &server.Server{}
	server.Init(conf, zkConfig)
	owner := &owner.Owner{}
	owner.InitOwner(conf, zkConfig, server)

	t.Logf("Initialized ORAM server with config: %+v", conf)
	initialPath, initialStash := owner.GenerateInitialData(conf)
	err = server.SetInitialData(initialPath, initialStash)
	if err != nil {
		t.Fatalf("Failed to set initial data: %v", err)
	}

	broadcastConfig := &config.PersonalConfig{
		PK: owner.ACConfig.PK,
		Di: owner.Sys.Di[1],

		IdToken: owner.Signatures[1],
	}
	client := &client.Client{}
	err = client.Init(1, conf, zkConfig, broadcastConfig, server, owner.AccessKey, owner.X)
	if err != nil {
		t.Fatalf("Failed to initialize ORAM client: %v", err)
	}
	addr := 0
	err = owner.UpdateAccessControl(1, addr, true, false)
	if err != nil {
		t.Fatalf("Failed to access ORAM: %v", err)
	}

	prev, err := client.Access(addr, nil)
	if err != nil {
		t.Fatalf("Failed to access ORAM: %v", err)
	}

	//check if prev is a array with 0x00
	if len(prev) != conf.BlockSize || !utils.IsZeroSlice(prev) {
		t.Errorf("Expected previous data to be zeroed, got: %x", prev)
	}
}

func TestWrite(t *testing.T) {
	addr := 1 // Block index to write to

	conf := &config.ORAMConfig{
		DbSize:     TEST_ORAM_CONFIG.DbSize,
		TreeHeight: TEST_ORAM_CONFIG.TreeHeight,
		BucketSize: TEST_ORAM_CONFIG.BucketSize,
		BlockSize:  TEST_ORAM_CONFIG.BlockSize,
		MaxClients: TEST_ORAM_CONFIG.MaxClients,
	}
	conf.ComputeTreeSize()
	zkConfig, err := genZkConfig(conf)
	if err != nil {
		t.Fatalf("Failed to generate zkConfig: %v", err)
	}
	server := &server.Server{}
	server.Init(conf, zkConfig)
	owner := &owner.Owner{}
	owner.InitOwner(conf, zkConfig, server)
	conf.OwnerPub = owner.Config.OwnerPub
	t.Logf("Initialized ORAM server with config: %+v", conf)
	initialPath, initialStash := owner.GenerateInitialData(conf)
	err = server.SetInitialData(initialPath, initialStash)
	if err != nil {
		t.Fatalf("Failed to set initial data: %v", err)
	}

	broadcastConfig := &config.PersonalConfig{
		PK: owner.ACConfig.PK,
		Di: owner.Sys.Di[1],

		IdToken: owner.Signatures[1],
	}
	client := &client.Client{}
	err = client.Init(1, conf, zkConfig, broadcastConfig, server, owner.AccessKey, owner.X)
	if err != nil {
		t.Fatalf("Failed to initialize ORAM client: %v", err)
	}

	msg := "Hello, ORAM!"
	msgBytes := []byte(msg)
	data := make([]byte, conf.BlockSize)
	copy(data, msgBytes)

	err = owner.UpdateAccessControl(1, addr, true, true)
	if err != nil {
		t.Fatalf("Failed to update access roots: %v", err)
	}

	prev, err := client.Access(addr, data)
	if err != nil {
		t.Fatalf("Failed to access ORAM: %v", err)
	}

	//check if prev is a array with 0x00
	if len(prev) != conf.BlockSize || !utils.IsZeroSlice(prev) {
		t.Errorf("Expected previous data to be zeroed, got: %x", prev)
	}

	new, err := client.Access(addr, data)
	if err != nil {
		t.Fatalf("Failed to access ORAM: %v", err)
	}

	//check if new is a array with msgBytes
	if len(new) != conf.BlockSize || !reflect.DeepEqual(new[:len(msgBytes)], msgBytes) {
		t.Errorf("Expected new data to be %x, got: %x", data, new)
	}
}

func TestWriteFail(t *testing.T) {
	addr := 1 // Block index to write to

	conf := &config.ORAMConfig{
		DbSize:     TEST_ORAM_CONFIG.DbSize,
		TreeHeight: TEST_ORAM_CONFIG.TreeHeight,
		BucketSize: TEST_ORAM_CONFIG.BucketSize,
		BlockSize:  TEST_ORAM_CONFIG.BlockSize,
		MaxClients: TEST_ORAM_CONFIG.MaxClients,
	}
	conf.ComputeTreeSize()
	zkConfig, err := genZkConfig(conf)
	if err != nil {
		t.Fatalf("Failed to generate zkConfig: %v", err)
	}
	server := &server.Server{}
	server.Init(conf, zkConfig)
	owner := &owner.Owner{}
	owner.InitOwner(conf, zkConfig, server)
	conf.OwnerPub = owner.Config.OwnerPub
	t.Logf("Initialized ORAM server with config: %+v", conf)
	initialPath, initialStash := owner.GenerateInitialData(conf)
	err = server.SetInitialData(initialPath, initialStash)
	if err != nil {
		t.Fatalf("Failed to set initial data: %v", err)
	}

	broadcastConfig := &config.PersonalConfig{
		PK: owner.ACConfig.PK,
		Di: owner.Sys.Di[1],

		IdToken: owner.Signatures[1],
	}
	client := &client.Client{}
	err = client.Init(1, conf, zkConfig, broadcastConfig, server, owner.AccessKey, owner.X)
	if err != nil {
		t.Fatalf("Failed to initialize ORAM client: %v", err)
	}

	msg := "Hello, ORAM!"
	msgBytes := []byte(msg)
	data := make([]byte, conf.BlockSize)
	copy(data, msgBytes)

	//clientAccessList[addr] = true // Allow write access to block addr
	err = owner.UpdateAccessControl(1, addr, true, false)
	if err != nil {
		t.Fatalf("Failed to update access roots: %v", err)
	}

	_, err = client.Access(addr, data)
	if err == nil {
		t.Fatalf("Expected access to fail due to no write access, but succeeded with data: %x", err)
	}

	// now updae the server to allow write access
	err = owner.UpdateAccessControl(1, addr, true, true)
	if err != nil {
		t.Fatalf("Failed to update access roots: %v", err)
	}
	new, err := client.Access(addr, data)
	if err != nil {
		t.Fatalf("Failed to access ORAM: %v", err)
	}
	if len(new) != conf.BlockSize || !utils.IsZeroSlice(new) {
		t.Errorf("Expected data to be zeroed, got: %x", new)
	}
}

func TestMultipleAccesses(t *testing.T) {

	conf := &config.ORAMConfig{
		DbSize:     TEST_ORAM_CONFIG.DbSize,
		TreeHeight: TEST_ORAM_CONFIG.TreeHeight,
		BucketSize: TEST_ORAM_CONFIG.BucketSize,
		BlockSize:  TEST_ORAM_CONFIG.BlockSize,
		MaxClients: TEST_ORAM_CONFIG.MaxClients,
	}
	conf.ComputeTreeSize()
	zkConfig, err := genZkConfig(conf)
	if err != nil {
		t.Fatalf("Failed to generate zkConfig: %v", err)
	}
	server := &server.Server{}
	server.Init(conf, zkConfig)
	owner := &owner.Owner{}
	owner.InitOwner(conf, zkConfig, server)
	t.Logf("Initialized ORAM server with config: %+v", conf)
	initialPath, initialStash := owner.GenerateInitialData(owner.Config)
	err = server.SetInitialData(initialPath, initialStash)
	if err != nil {
		t.Fatalf("Failed to set initial data: %v", err)
	}

	broadcastConfig := &config.PersonalConfig{
		PK: owner.ACConfig.PK,
		Di: owner.Sys.Di[1],

		IdToken: owner.Signatures[1],
	}
	client := &client.Client{}
	err = client.Init(1, conf, zkConfig, broadcastConfig, server, owner.AccessKey, owner.X)
	if err != nil {
		t.Fatalf("Failed to initialize ORAM client: %v", err)
	}

	//choose a subset of blocks to access and access them multiple times

	accessedBlocks := []int{0, 1, 2, 3, 4, 5}
	sim := make([][]byte, len(accessedBlocks))
	for i := range accessedBlocks {
		sim[i] = make([]byte, conf.BlockSize)
		owner.UpdateAccessControl(1, accessedBlocks[i], true, true)
		owner.WaitAccessFinished()
	}
	N := 3
	for i := 0; i < N; i++ {
		for _, block := range accessedBlocks {

			m := make([]byte, conf.BlockSize)
			crand.Read(m)
			prev, err := client.Access(block, m)
			if err != nil {
				t.Fatalf("Failed to access ORAM on iteration %d for block %d: %v", i, block, err)
			}
			if len(prev) != conf.BlockSize || !reflect.DeepEqual(prev, sim[block]) {
				t.Fatalf("Expected previous data to be %x for block %d on iteration %d, got: %x len %d %d", sim[block], block, i, prev, len(prev), len(sim[block]))
			}
			// Update the simulated data
			copy(sim[block], m)
			client.WaitAccessFinished()
		}
	}

	if err != nil {
		t.Fatalf("Failed to access ORAM after multiple accesses: %v", err)
	}

}
