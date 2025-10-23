package mycircuits

import (
	tedwardsId "github.com/consensys/gnark-crypto/ecc/twistededwards"
	"github.com/consensys/gnark/frontend"
	tedwards "github.com/consensys/gnark/std/algebra/native/twistededwards"
)

type ElgamalCiphertext struct {
	C [2]tedwards.Point
}

type ElGamalEnc struct {
	M tedwards.Point
	Y tedwards.Point `gnark:",public"`
	R frontend.Variable
}

func (e *ElGamalEnc) Define(api frontend.API) ElgamalCiphertext {
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	params, err := tedwards.GetCurveParams(tedwardsId.BLS12_381)
	if err != nil {
		panic(err)
	}
	base_point := tedwards.Point{
		X: params.Base[0],
		Y: params.Base[1],
	}
	c1 := curve.ScalarMul(base_point, e.R)
	c2 := curve.ScalarMul(e.Y, e.R)
	c2 = curve.Add(c2, e.M)

	return ElgamalCiphertext{
		C: [2]tedwards.Point{
			c1,
			c2,
		},
	}
}

type ElGamalDec struct {
	C ElgamalCiphertext
	X frontend.Variable
}

func (d *ElGamalDec) Define(api frontend.API) tedwards.Point {
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	xC1 := curve.ScalarMul(d.C.C[0], d.X)
	negXc1 := curve.Neg(xC1)
	m := curve.Add(d.C.C[1], negXc1)

	return m
}

type ElGamalRerand struct {
	C ElgamalCiphertext
	Y tedwards.Point `gnark:",public"`
	R frontend.Variable
}

func (e *ElGamalRerand) Define(api frontend.API) ElgamalCiphertext {
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	params, err := tedwards.GetCurveParams(tedwardsId.BLS12_381)
	if err != nil {
		panic(err)
	}
	base_point := tedwards.Point{
		X: params.Base[0],
		Y: params.Base[1],
	}
	rG := curve.ScalarMul(base_point, e.R)
	c1 := curve.Add(e.C.C[0], rG)

	rY := curve.ScalarMul(e.Y, e.R)
	c2 := curve.Add(e.C.C[1], rY)

	return ElgamalCiphertext{
		C: [2]tedwards.Point{
			c1,
			c2,
		},
	}
}

type ElGamalCheckRerand struct {
	C ElgamalCiphertext `gnark:",public"`
	D ElgamalCiphertext `gnark:",public"`
	X frontend.Variable
}

// D2 - C2 = M + (r' + r)Y - M - rY = (r' - 1)Y = x(r' - 1)G
// D1 - C1 = (r' + r)G - rG = (r' - 1)G
func (e *ElGamalCheckRerand) Define(api frontend.API) frontend.Variable { //1 if all good, 0 if not
	curve, _ := tedwards.NewEdCurve(api, tedwardsId.BLS12_381)

	c2_neg := curve.Neg(e.C.C[1])
	d2_c2 := curve.Add(e.D.C[1], c2_neg)
	c1_neg := curve.Neg(e.C.C[0])
	d1_c1 := curve.Add(e.D.C[0], c1_neg)

	xd1_c1 := curve.ScalarMul(d1_c1, e.X)

	// api.AssertIsEqual(d2_c2.X, xd1_c1.X)
	// api.AssertIsEqual(d2_c2.Y, xd1_c1.Y)
	return api.And(api.IsZero(api.Sub(d2_c2.X, xd1_c1.X)), api.IsZero(api.Sub(d2_c2.Y, xd1_c1.Y)))
}
