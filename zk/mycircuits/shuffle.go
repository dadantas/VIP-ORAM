package mycircuits

import (
	"github.com/consensys/gnark/frontend"
)

// Permutation according to the permutation vector and has valid rerandomization of ciphertexts
type ShuffleCorrectnessOnly struct {
	X frontend.Variable
	C []ElgamalCiphertext
	D []ElgamalCiphertext
	P []frontend.Variable
	//I frontend.Variable // index of the block to ignore should be +1 so 0 is reserved for the case where no block changed
}

func (circuit *ShuffleCorrectnessOnly) Define(api frontend.API) error {
	// Check if the permutation is valid
	for i := range circuit.P {
		for j := range circuit.P {
			if i != j {
				api.AssertIsDifferent(circuit.P[i], circuit.P[j])
			}
		}
	}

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
		api.AssertIsEqual(ok, 1)
	}

	return nil
}
