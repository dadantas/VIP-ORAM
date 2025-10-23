package mycircuits

import (
	"errors"

	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"
	"github.com/consensys/gnark/std/algebra/native/twistededwards"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
	"github.com/consensys/gnark/std/hash"
	"github.com/consensys/gnark/std/hash/mimc"
	"github.com/consensys/gnark/std/signature/eddsa"
	"github.com/liyue201/gnark-circomlib/circuits"
)

type VerifyEddsaSignature struct {
	Pub       eddsa.PublicKey
	Signature eddsa.Signature
	Msg       frontend.Variable
}

func (circuit *VerifyEddsaSignature) Define(api frontend.API) frontend.Variable {
	curve, _ := twistededwards.NewEdCurve(api, tedwardsId.BLS12_381)

	mimc, _ := mimc.NewMiMC(api)

	// Verify the signature
	return Verify(curve, circuit.Signature, circuit.Msg, circuit.Pub, &mimc)
}

type CheckWriteAccess struct {
	//Valid client id
	Id     frontend.Variable
	PubKey eddsa.PublicKey
	Sig    eddsa.Signature

	// Valid write access
	X           frontend.Variable
	WriteHeader ElgamalCiphertext
	MkPath      []frontend.Variable
	Root        frontend.Variable
}

func (circuit *CheckWriteAccess) Define(api frontend.API) frontend.Variable {
	mimc, _ := mimc.NewMiMC(api)
	mimc.Write(circuit.Id)
	identifier := mimc.Sum()
	// Verify validity of client token
	validClient := VerifyEddsaSignature{
		Pub:       circuit.PubKey,
		Signature: circuit.Sig,
		Msg:       identifier,
	}
	okId := validClient.Define(api)
	api.Println("Ok id", okId)
	api.AssertIsEqual(okId, 1)

	api.Println("identifier", identifier)
	api.Println("mk leaf", circuit.MkPath[0])
	// Check inclusion proof in write access root is the one in the writeheader
	ok := api.IsZero(api.Sub(identifier, circuit.MkPath[0]))
	api.Println("Ok mk path leaf", ok)
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	params, err := tedwards.GetCurveParams(tedwardsId.BLS12_381)
	if err != nil {
		panic(err)
	}
	base_point := tedwards.Point{
		X: params.Base[0],
		Y: params.Base[1],
	}
	mapped := curve.ScalarMul(base_point, circuit.Root)
	decCirc := ElGamalDec{
		C: circuit.WriteHeader,
		X: circuit.X,
	}
	dec := decCirc.Define(api)
	okPath := MerkleProof{
		RootHash: circuit.Root,
		Path:     circuit.MkPath,
	}
	mimc.Reset()
	ok = api.And(ok, okPath.VerifyProof(api, &mimc, circuit.Id))

	ok = api.And(ok, api.And(circuits.IsEqual(api, mapped.X, dec.X), circuits.IsEqual(api, mapped.Y, dec.Y)))
	return ok
}

// FROM "github.com/consensys/gnark/std/signature/eddsa" But without assert
func Verify(curve twistededwards.Curve, sig eddsa.Signature, msg frontend.Variable, pubKey eddsa.PublicKey, hash hash.FieldHasher) frontend.Variable {

	// compute H(R, A, M)
	hash.Write(sig.R.X)
	hash.Write(sig.R.Y)
	hash.Write(pubKey.A.X)
	hash.Write(pubKey.A.Y)
	hash.Write(msg)
	hRAM := hash.Sum()

	base := twistededwards.Point{
		X: curve.Params().Base[0],
		Y: curve.Params().Base[1],
	}

	//[S]G-[H(R,A,M)]*A
	_A := curve.Neg(pubKey.A)
	Q := curve.DoubleBaseScalarMul(base, _A, sig.S, hRAM)
	curve.AssertIsOnCurve(Q)

	//[S]G-[H(R,A,M)]*A-R
	Q = curve.Add(curve.Neg(Q), sig.R)

	// [cofactor]*(lhs-rhs)
	log := logger.Logger()
	if !curve.Params().Cofactor.IsUint64() {
		err := errors.New("invalid cofactor")
		log.Err(err).Str("cofactor", curve.Params().Cofactor.String()).Send()
		return err
	}
	cofactor := curve.Params().Cofactor.Uint64()
	switch cofactor {
	case 4:
		Q = curve.Double(curve.Double(Q))
	case 8:
		Q = curve.Double(curve.Double(curve.Double(Q)))
	default:
		log.Warn().Str("cofactor", curve.Params().Cofactor.String()).Msg("curve cofactor is not implemented")
	}

	// curve.API().AssertIsEqual(Q.X, 0)
	// curve.API().AssertIsEqual(Q.Y, 1)

	return curve.API().And(circuits.IsEqual(curve.API(), Q.X, 0), circuits.IsEqual(curve.API(), Q.Y, 1))
}
