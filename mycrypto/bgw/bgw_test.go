package bgw

import (
	"fmt"
	"testing"
	"time"
)

var CLIENT_COUNT = 10000

func BenchmarkSetup(b *testing.B) {
	sys := &BGWSystem{}
	err := sys.Setup(CLIENT_COUNT)
	if err != nil {
		b.Fatalf("Failed to setup BkemSystem: %v", err)
	}
}

func BenchmarkGetEncryptionKey(b *testing.B) {
	sys := &BGWSystem{}
	err := sys.Setup(CLIENT_COUNT)
	if err != nil {
		b.Fatalf("Failed to setup global parameters: %v", err)
	}

	var c, k int
	for c = 2; c <= sys.PK.Params.N; c *= 2 {
		S := make([]int, c)
		for k = 0; k < c; k++ {
			S[k] = k
		}
		b.ResetTimer()
		b.Run(fmt.Sprintf("len(S)=%d", len(S)), func(b *testing.B) {
			keypair := &KeyPair{}
			err = keypair.GetEncryptionKey(S, sys)
			if err != nil {
				b.Fatal(err)
			}
		})
	}

}

func BenchmarkGetDecryptionKey(b *testing.B) {

	sys := &BGWSystem{}
	err := sys.Setup(CLIENT_COUNT)
	if err != nil {
		b.Fatalf("Failed to setup BkemSystem: %v", err)
	}
	var c, j int
	for c = 2; c <= sys.PK.Params.N; c *= 2 {
		S := make([]int, c)
		for j = 0; j < c; j++ {
			S[j] = j
		}
		keypair := &KeyPair{}
		err = keypair.GetEncryptionKey(S, sys)
		if err != nil {
			b.Fatal(err)
		}
		b.ResetTimer()
		b.Run(fmt.Sprintf("len(S)=%d", len(S)), func(b *testing.B) {
			k, err := GetDecryptionKey(S, c, 0, sys.Di[0], keypair.Hdr, sys.PK)
			if err != nil {
				b.Fatal(err)
			}
			if !k.Equal(keypair.K) {
				b.Errorf("Decryption key does not match for j = %d", j)
			}
		})
	}
}

func TestBKEM(t *testing.T) {

	sys := &BGWSystem{}
	err := sys.Setup(CLIENT_COUNT)
	if err != nil {
		t.Fatalf("Failed to setup BkemSystem: %v", err)
	}
	var sumEncryptTime, sumDecryptTime time.Duration

	var c, k, j int
	for c = 2; c <= sys.PK.Params.N; c *= 2 {
		S := make([]int, c)
		print("\nTesting with S = [")
		for k = 0; k < c; k++ {
			S[k] = k
			print(S[k], " ")
		}
		println("]\n\n")

		start := time.Now()
		keypair := &KeyPair{}
		err = keypair.GetEncryptionKey(S, sys)
		if err != nil {
			t.Fatalf("Failed to get encryption key: %v", err)
		}
		sumEncryptTime += time.Since(start)
		fmt.Printf("Header Size: %d\n", len(keypair.Hdr.HDR)+1)
		fmt.Printf("Header Size in bytes: %d\n", len(keypair.Hdr.Bytes()))
		for j = 0; j < sys.PK.Params.N; j++ {
			start = time.Now()
			k, err := GetDecryptionKey(S, c, j, sys.Di[j], keypair.Hdr, sys.PK)
			if err != nil {
				t.Fatalf("Failed to get decryption key: %v", err)
			}
			sumDecryptTime += time.Since(start)
			if k.Equal(keypair.K) {
				if j >= c {
					t.Errorf("Error: Decryption key matches but should not for j =%d", j)
				}
			} else {
				if j < c {
					t.Errorf("Error: Decryption key does not match for j =%d", j)
				}
			}
		}
	}

}

// func TestPKGob(t *testing.T) { //pbc requires a instance of global parameters in each pc pbc.Element are tied to the pairing instance
// 	gparams, err := SetupGlobalParams(PSTR, 1000)
// 	if err != nil {
// 		t.Fatalf("Failed to setup global parameters: %v", err)
// 	}

// 	sys := &BGWSystem{}
// 	err = sys.Setup(gparams)
// 	if err != nil {
// 		t.Fatalf("Failed to setup BkemSystem: %v", err)
// 	}
// 	S := []int{0, 1, 2, 3, 4}

// 	keypair := &KeyPair{}
// 	err = keypair.GetEncryptionKey(S, sys, gparams)
// 	if err != nil {
// 		t.Fatalf("Failed to get encryption key: %v", err)
// 	}

// 	buf := new(bytes.Buffer)
// 	enc := gob.NewEncoder(buf)
// 	err = enc.Encode(sys.PK)
// 	if err != nil {
// 		t.Fatalf("Failed to encode PublicKey: %v", err)
// 	}

// 	// client receives the PublicKey and decodes it
// 	gparams2, err := SetupGlobalParams(PSTR, 1000)
// 	if err != nil {
// 		t.Fatalf("Failed to setup global parameters: %v", err)
// 	}
// 	dec := gob.NewDecoder(buf)
// 	pk := &PublicKey{}
// 	pk.Params = gparams2
// 	err = dec.Decode(&pk)
// 	if err != nil {
// 		t.Fatalf("Failed to decode PublicKey: %v", err)
// 	}

// 	Hdr2 := make([]*pbc.Element, len(keypair.HDR))
// 	for i := range keypair.HDR {
// 		Hdr2[i] = gparams2.Pairing.NewG1()
// 		Hdr2[i].SetBytes(keypair.HDR[i].Bytes())
// 	}

// 	//convert from param1 to param2
// 	Di_0 := gparams2.Pairing.NewG1()
// 	Di_0.SetBytes(sys.Di[0].Bytes())
// 	k, err := GetDecryptionKey(gparams2, S, len(S), 0, Di_0, Hdr2, pk)
// 	if err != nil {
// 		t.Fatalf("Failed to get decryption key: %v", err)
// 	}
// 	kBytes := keypair.K.Bytes()
// 	k2Bytes := k.Bytes()

// 	if !reflect.DeepEqual(kBytes, k2Bytes) {
// 		t.Errorf("Decryption key does not match after gob encoding/decoding: expected %x, got %x", kBytes, k2Bytes)
// 	}

// }

// func TestPBCInstances(t *testing.T) {
// 	gparams, err := SetupGlobalParams(PSTR, 1000)
// 	if err != nil {
// 		t.Fatalf("Failed to setup global parameters: %v", err)
// 	}

// 	sys := &BGWSystem{}
// 	err = sys.Setup(gparams)
// 	if err != nil {
// 		t.Fatalf("Failed to setup BkemSystem: %v", err)
// 	}
// 	S := []int{0, 1, 2, 3, 4}

// 	keypair := &KeyPair{}
// 	err = keypair.GetEncryptionKey(S, sys, gparams)
// 	if err != nil {
// 		t.Fatalf("Failed to get encryption key: %v", err)
// 	}

// 	hdrBytes := make([][]byte, len(keypair.HDR))
// 	for i, hdr := range keypair.HDR {
// 		hdrBytes[i] = hdr.Bytes()
// 	}
// 	diBytes := sys.Di[0].Bytes()
// 	buf := new(bytes.Buffer)
// 	enc := gob.NewEncoder(buf)
// 	err = enc.Encode(sys.PK)
// 	if err != nil {
// 		t.Fatalf("Failed to encode PublicKey: %v", err)
// 	}

// 	gparams2, err := SetupGlobalParams(PSTR, 1000)
// 	if err != nil {
// 		t.Fatalf("Failed to setup global parameters: %v", err)
// 	}
// 	hdr2 := make([]*pbc.Element, len(hdrBytes))
// 	for i, hdr := range hdrBytes {
// 		hdr2[i] = gparams2.Pairing.NewG1()
// 		hdr2[i].SetBytes(hdr)
// 	}
// 	dec := gob.NewDecoder(buf)
// 	pk := &PublicKey{}
// 	pk.Params = gparams2
// 	err = dec.Decode(&pk)
// 	if err != nil {
// 		t.Fatalf("Failed to decode PublicKey: %v", err)
// 	}

// 	di2 := gparams2.Pairing.NewG1()
// 	di2.SetBytes(diBytes)
// 	k, err := GetDecryptionKey(gparams2, S, len(S), 0, di2, hdr2, pk)
// 	if err != nil {
// 		t.Fatalf("Failed to get decryption key: %v", err)
// 	}

// 	if reflect.DeepEqual(k.Bytes(), keypair.K.Bytes()) {
// 		t.Logf("Decryption key matches after conversion: %x", k.Bytes())
// 	} else {
// 		t.Errorf("Decryption key does not match after conversion: expected %x, got %x", keypair.K.Bytes(), k.Bytes())
// 	}

// }
