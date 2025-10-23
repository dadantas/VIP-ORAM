package mycircuits

import (
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/liyue201/gnark-circomlib/circuits"
)

type SelCipher3 struct {
	I frontend.Variable
	C []ElgamalCiphertext
}

func (circuit *SelCipher3) Define(api frontend.API) ElgamalCiphertext {
	// Convert [][4]frontend.Variable to [][]frontend.Variable
	flattenedSlices := make([][]frontend.Variable, len(circuit.C))
	for i := range circuit.C {
		row := make([]frontend.Variable, 4)
		row[0] = circuit.C[i].C[0].X
		row[1] = circuit.C[i].C[0].Y
		row[2] = circuit.C[i].C[1].X
		row[3] = circuit.C[i].C[1].Y
		flattenedSlices[i] = row
	}

	out := circuits.Multiplexer(api, flattenedSlices, circuit.I)

	return ElgamalCiphertext{
		C: [2]tedwards.Point{
			{
				X: out[0],
				Y: out[1],
			},
			{
				X: out[2],
				Y: out[3],
			},
		},
	}
}

type PathORAMBlock struct {
	Metadata    ElgamalCiphertext
	WriteHeader ElgamalCiphertext // Root of the write control mk tree
	ACHeader    ElgamalCiphertext // access control header
	Data        ElgamalCiphertext //this should be a homomorphic hash of the data
}

type SelectPathBlock struct {
	I frontend.Variable
	C []PathORAMBlock
}

func (circuit *SelectPathBlock) Define(api frontend.API) PathORAMBlock {
	// Convert [][4]frontend.Variable to [][]frontend.Variable
	flattenedSlices := make([][]frontend.Variable, len(circuit.C))
	for i := range circuit.C {
		row := make([]frontend.Variable, 4*2*2)
		row[0] = circuit.C[i].Metadata.C[0].X
		row[1] = circuit.C[i].Metadata.C[0].Y
		row[2] = circuit.C[i].Metadata.C[1].X
		row[3] = circuit.C[i].Metadata.C[1].Y
		row[4] = circuit.C[i].ACHeader.C[0].X
		row[5] = circuit.C[i].ACHeader.C[0].Y
		row[6] = circuit.C[i].ACHeader.C[1].X
		row[7] = circuit.C[i].ACHeader.C[1].Y
		row[8] = circuit.C[i].Data.C[0].X
		row[9] = circuit.C[i].Data.C[0].Y
		row[10] = circuit.C[i].Data.C[1].X
		row[11] = circuit.C[i].Data.C[1].Y
		row[12] = circuit.C[i].WriteHeader.C[0].X
		row[13] = circuit.C[i].WriteHeader.C[0].Y
		row[14] = circuit.C[i].WriteHeader.C[1].X
		row[15] = circuit.C[i].WriteHeader.C[1].Y
		flattenedSlices[i] = row
	}

	out := circuits.Multiplexer(api, flattenedSlices, circuit.I)
	block := PathORAMBlock{
		Metadata: ElgamalCiphertext{
			C: [2]tedwards.Point{
				{
					X: out[0],
					Y: out[1],
				},
				{
					X: out[2],
					Y: out[3],
				},
			},
		},

		ACHeader: ElgamalCiphertext{
			C: [2]tedwards.Point{
				{
					X: out[4],
					Y: out[5],
				},
				{
					X: out[6],
					Y: out[7],
				},
			},
		},
		Data: ElgamalCiphertext{
			C: [2]tedwards.Point{
				{
					X: out[8],
					Y: out[9],
				},
				{
					X: out[10],
					Y: out[11],
				},
			},
		},
		WriteHeader: ElgamalCiphertext{
			C: [2]tedwards.Point{
				{
					X: out[12],
					Y: out[13],
				},
				{
					X: out[14],
					Y: out[15],
				},
			},
		},
	}
	return block
}

// Permutation according to the permutation vector and has valid rerandomization of ciphertexts
type ShuffleCorrectness struct {
	X frontend.Variable
	C []ElgamalCiphertext
	D []ElgamalCiphertext
	P []frontend.Variable
	//I frontend.Variable // index of the block to ignore should be +1 so 0 is reserved for the case where no block changed
}

func (circuit *ShuffleCorrectness) Define(api frontend.API) (frontend.Variable, frontend.Variable) {
	// Check if the permutation is valid
	for i := range circuit.P {
		for j := range circuit.P {
			if i != j {
				api.AssertIsDifferent(circuit.P[i], circuit.P[j])
			}
		}
	}

	j := frontend.Variable(0)
	k := frontend.Variable(circuit.P[0])
	valid := frontend.Variable(1) // is 1 until a rerand fails
	for i := range circuit.D {
		sel := SelCipher3{
			I: circuit.P[i],
			C: circuit.C,
		}
		pc := sel.Define(api)

		ElgamalRerandCheck := ElGamalCheckRerand{
			C: pc,
			D: circuit.D[i],
			X: circuit.X,
		}
		ok := ElgamalRerandCheck.Define(api)
		// can only fail once otherwise needs to be a valid rerandomization j != 0 || k != 0 ==> ok
		//api.Println("ok:", ok, "i:", i, "j:", j, "k:", k, "P[i]:", circuit.P[i])

		api.AssertIsEqual(api.Or(valid, ok), 1) // can only fail once, otherwise it is not a read or write
		j = api.Select(ok, j, i)
		k = api.Select(ok, k, circuit.P[i])
		valid = api.And(valid, ok) // if rerand check fails once, then its not a read as some block changed
	}

	return k, j
}

type IsSubPath struct {
	X frontend.Variable
	C ElgamalCiphertext `gnark:",public"`
	L frontend.Variable `gnark:",public"` // leaf of the path we are working on
}

func (circuit *IsSubPath) Define(api frontend.API, h, maxH int) error {
	metadata_dec := ElGamalDec{
		C: circuit.C,
		X: circuit.X,
	}
	m := metadata_dec.Define(api)

	isDummy := api.And(api.IsZero(m.X), circuits.IsEqual(api, m.Y, frontend.Variable(1))) // check if the metadata is a dummy block

	l := api.ToBinary(m.X)
	p := api.ToBinary(circuit.L)
	ok := frontend.Variable(1)

	//first 8 bytes need to be 0xff for metadata to be valid
	for i := range 8 * 8 {
		//api.AssertIsEqual(l[i], 1)
		ok = api.And(ok, circuits.IsEqual(api, l[i], 1)) // check if the first 8 bytes are all 1s
	}
	// check if the leaf is in the path
	for i := h; i < maxH; i++ {
		ok = api.And(ok, api.IsZero(api.Sub(p[i], l[8*8+i])))
	}
	//api.Println("ok:", ok, "isDummy:", isDummy, "h:", h, "maxH:", maxH)
	ok = api.Or(ok, isDummy) //either in the subpath or its a dummy block
	api.AssertIsEqual(ok, 1)
	return nil
}

type CheckPositionMapUpdate struct {
	X          frontend.Variable
	C          ElgamalCiphertext // old metadata
	D          ElgamalCiphertext // new metadata
	TreeHeight int               // height of the tree, used to check if the metadata is valid
}

func (circuit *CheckPositionMapUpdate) Define(api frontend.API) error {
	// Decrypt the old and new metadata
	oldMetadata := ElGamalDec{
		C: circuit.C,
		X: circuit.X,
	}
	newMetadata := ElGamalDec{
		C: circuit.D,
		X: circuit.X,
	}

	oldMeta := oldMetadata.Define(api)
	newMeta := newMetadata.Define(api)
	om := api.ToBinary(oldMeta.X)
	nm := api.ToBinary(newMeta.X)
	// api.Println(om...)
	// api.Println(nm...)
	// api.Println(api.FromBinary(om...))
	// api.Println(api.FromBinary(nm...))
	// new metadata must start with 0xff bytes
	for i := 0; i < 8*8; i++ {
		api.AssertIsEqual(om[i], 1) // check if the first 8 bytes are all 1s
		api.AssertIsEqual(nm[i], 1) // check if the first 8 bytes are all 1s
	}

	// new leaf must be
	for i := circuit.TreeHeight + 8*8; i < 2*8*8; i++ {
		api.AssertIsEqual(nm[i], 0) // leaf goes up to 2^(TreeHeight-1), so the rest must be 0
	}
	// addr must remain the same
	for i := 2 * 8 * 8; i < 3*8*8; i++ {
		api.AssertIsEqual(om[i], nm[i]) // address must remain the same
	}

	return nil
}

// A valid PathORAM eviction
// 1. Check that the evicted blocks are in the correct subpaths
// 2. Check that the permutation is valid and blocks are validly rerandomized
// 3. 1 of the blocks has different metadata and data if its a write
// 4. Check that the position map was updated according to the new metadata and has been validly rerandomized
// 5. Check the access control for write access

type ValidPathEvict struct {
	ClientId frontend.Variable
	OwnerPub eddsa.PublicKey `gnark:",public"`
	IdToken  eddsa.Signature
	MkPath   []frontend.Variable
	Root     frontend.Variable

	// Encryption
	X frontend.Variable
	Y tedwards.Point `gnark:",public"`

	//PathUpdate
	Update ElgamalCiphertext `gnark:",public"` // New leaf and address

	// If valid then it's the owner accessing
	Nonce    frontend.Variable `gnark:",public"`
	OwnerSig eddsa.Signature

	//BlockIndex frontend.Variable // index of the block we are working on, used to check if write and newLeaf is correct
	// Path Eviction
	P          []frontend.Variable
	C          []PathORAMBlock     `gnark:",public"` // path and stash meta || data
	D          []PathORAMBlock     `gnark:",public"` // new path and stash
	HC         []ElgamalCiphertext `gnark:",public"` // Full Homomorphic hash metadata || hash(data)
	HD         []ElgamalCiphertext `gnark:",public"` // Full Homomorphic hash metadata || hash(data)
	L          frontend.Variable   `gnark:",public"` // leaf of the path we are working on
	Z          int                 // number of blocks in a bucket
	TreeHeight int                 // height of the tree
}

func (circuit *ValidPathEvict) Define(api frontend.API) error {
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	params, err := tedwards.GetCurveParams(tedwardsId.BLS12_381)
	if err != nil {
		panic(err)
	}
	base_point := tedwards.Point{
		X: params.Base[0],
		Y: params.Base[1],
	}
	Y := curve.ScalarMul(base_point, circuit.X)
	api.AssertIsEqual(Y.X, circuit.Y.X)
	api.AssertIsEqual(Y.Y, circuit.Y.Y)

	//api.Println("ValidPathEvict Define called")
	//first check metadata and current path
	plen := len(circuit.C) / 2
	for i := range plen {
		checkSubPath := IsSubPath{
			X: circuit.X,
			C: circuit.D[i].Metadata,
			L: circuit.L,
		}
		h := i / circuit.Z

		checkSubPath.Define(api, h, circuit.TreeHeight)

	}
	//api.Println("Subpath checks passed")
	// now check the permutation
	checkPerm := ShuffleCorrectness{
		X: circuit.X,
		C: circuit.HC,
		D: circuit.HD,
		P: circuit.P,
		//I: circuit.BlockIndex, // index of the block we are working on, used to check if write and newLeaf is corrects
	}
	i, j := checkPerm.Define(api) //returns the index of where the rerand failed  (TODO: Edge case where is a read and newLeaf is the same as oldLeaf so its as if no block change happened)

	//api.Println("i:", i, "j:", j)
	// //check if metadata matches the postion map
	selectOldBlock := SelectPathBlock{
		I: i,
		C: circuit.C,
	}
	oldBlock := selectOldBlock.Define(api)
	selectNewBlock := SelectPathBlock{
		I: j,
		C: circuit.D,
	}
	newBlock := selectNewBlock.Define(api)

	// Check that the update is valid
	validUpdate := ElGamalCheckRerand{
		C: circuit.Update,
		D: newBlock.Metadata,
		X: circuit.X,
	}
	okUpdate := validUpdate.Define(api)
	api.Println("okUpdate:", okUpdate)
	api.AssertIsEqual(okUpdate, 1) // update must be valid

	isWriteC := ElGamalCheckRerand{
		C: oldBlock.Data,
		D: newBlock.Data,
		X: circuit.X,
	}
	isWrite := api.Sub(1, isWriteC.Define(api)) // check if the data has changed, if it has then it is a write, otherwise it is a read
	//api.Println("isWrite:", isWrite)
	//check that the pm update is valid
	checkPM := CheckPositionMapUpdate{
		X:          circuit.X,
		C:          oldBlock.Metadata,
		D:          newBlock.Metadata,
		TreeHeight: circuit.TreeHeight,
	}
	checkPM.Define(api)

	// Check that the read header is still the same
	rerand := ElGamalCheckRerand{
		C: oldBlock.ACHeader,
		D: newBlock.ACHeader,
		X: circuit.X,
	}
	ok := rerand.Define(api)
	api.Println("ok:", ok)
	CanWriteC := CheckWriteAccess{
		Id:     circuit.ClientId,
		PubKey: circuit.OwnerPub,
		Sig:    circuit.IdToken,

		X:           circuit.X,
		WriteHeader: newBlock.WriteHeader,
		MkPath:      circuit.MkPath,
		Root:        circuit.Root,
	}
	okWrite := CanWriteC.Define(api)
	ok = api.And(ok, api.Or(api.And(isWrite, okWrite), api.Sub(1, isWrite))) // if it is a write, then we need to check the write access, otherwise we don't
	api.Println("ok:", ok, "isWrite:", isWrite, "okWrite:", okWrite)

	// Is owner
	validSig := VerifyEddsaSignature{
		Pub:       circuit.OwnerPub,
		Signature: circuit.OwnerSig,
		Msg:       circuit.Nonce,
	}
	isOwner := validSig.Define(api)
	api.Println("isOwner", isOwner)
	api.AssertIsEqual(api.Or(isOwner, ok), 1) // if all checks are ok, then ok should be 1

	return nil
}
