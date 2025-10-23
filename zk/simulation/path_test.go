package simulation

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/test"
	"github.com/dadantas/go_proof/mycrypto"
	oram_utils "github.com/dadantas/go_proof/oram/utils"
	"github.com/dadantas/go_proof/utils"
	"github.com/dadantas/go_proof/zk/mycircuits"
)

func TestGenRandLeaf(t *testing.T) {
	height := 4
	leaf := oram_utils.GenRandLeaf(height)
	t.Logf("Generated leaf: %d", leaf)
	t.Logf("Max leaf value: %d", (1 << (height - 1)))
	if leaf >= (1 << (height - 1)) {
		t.Errorf("Leaf %d is not less than max leaf value %d", leaf, (1 << (height - 1)))
	}
}

func TestCheckBelongsInPath(t *testing.T) {
	treeHeight := 4

	leaf := 5   // 0101
	path := 6   // 0110
	height := 1 //height is counted from root and starts from 0
	if !oram_utils.CheckBelongsInPath(leaf, path, height, treeHeight) {
		t.Errorf("Leaf %d does not belong in path %d at height %d", leaf, path, height)
	}

	leaf = 2   // 0010
	path = 3   // 0011
	height = 1 //height is counted from root and starts from 0
	if !oram_utils.CheckBelongsInPath(leaf, path, height, treeHeight) {
		t.Errorf("Leaf %d does not belong in path %d at height %d", leaf, path, height)
	}

	leaf = 7   // 0111
	path = 8   // 1000
	height = 1 //height is counted from root and starts from 0
	if oram_utils.CheckBelongsInPath(leaf, path, height, treeHeight) {
		t.Errorf("Leaf %d belongs in path %d at height %d", leaf, path, height)
	}
}

func TestGenRandLeafInPath(t *testing.T) {
	treeHeight := 4
	path := 6   // 0110
	height := 1 //height is counted from root and starts from 0
	leaf := oram_utils.GenRandLeafInPath(treeHeight, height, path)
	t.Logf("Generated leaf in path: %d", leaf)
	if !oram_utils.CheckBelongsInPath(leaf, path, height, treeHeight) {
		t.Errorf("Leaf %d does not belong in path %d at height %d", leaf, path, height)
	}
}

type IsSubPathTest struct {
	X frontend.Variable
	C mycircuits.ElgamalCiphertext `gnark:",public"`
	L frontend.Variable            `gnark:",public"` // leaf of the path we are working on
}

func (circuit *IsSubPathTest) Define(api frontend.API) error {
	isSubPath := mycircuits.IsSubPath{
		X: circuit.X,
		C: circuit.C,
		L: circuit.L,
	}

	isSubPath.Define(api, 2, 4)

	return nil
}

func TestInSubPathCircuit(t *testing.T) {

	x, Y := mycrypto.GenKeyPair()
	treeHeight := 4
	path := 6   // 0110
	height := 1 //height is counted from root and starts from 0
	leaf := oram_utils.GenRandLeafInPath(treeHeight, height, path)
	println("Leaf in path: ", leaf)
	// Convert int to int64 for consistent size

	M := mycrypto.MapToCurve(oram_utils.GetMetadataBytes(leaf, 0))[0]
	r := utils.RandScalar()
	cipher := mycrypto.ElgamalEncrypt(&M, Y, r)

	assert := test.NewAssert(t)

	var c IsSubPathTest
	assert.ProverSucceeded(&c, &IsSubPathTest{
		X: x,
		C: cipher.ToCircuit(),

		L: path,
	}, test.WithCurves(ecc.BLS12_381), test.WithCurves(ecc.BLS12_381))
}
