package utils

import (
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"math/rand"
	"sync"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/rs/zerolog/log"
)

// Reduce takes a slice and reduces it using a binary tree approach
func Reduce[T any](slice []T, fn func(T, T) T) T {
	if len(slice) == 0 {
		panic("cannot reduce empty slice")
	}
	if len(slice) == 1 {
		return slice[0]
	}

	mid := len(slice) / 2
	left := Reduce(slice[:mid], fn)
	right := Reduce(slice[mid:], fn)
	return fn(left, right)
}

func ParallelReduce[T any](slice []T, fn func(T, T) T) T {
	if len(slice) == 0 {
		panic("cannot reduce empty slice")
	}
	if len(slice) == 1 {
		return slice[0]
	}
	if len(slice) < 1000 { // cutoff to avoid goroutine overhead
		return Reduce(slice, fn)
	}

	mid := len(slice) / 2
	var left, right T

	done := make(chan struct{})
	go func() {
		left = ParallelReduce(slice[:mid], fn)
		done <- struct{}{}
	}()
	right = ParallelReduce(slice[mid:], fn)
	<-done

	return fn(left, right)
}

func ParallelMap[T any, O any](input []T, fn func(T, int) O, numWorkers int) []O {
	output := make([]O, len(input))
	var wg sync.WaitGroup

	jobs := make(chan int, len(input))

	// Start worker goroutines
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				output[i] = fn(input[i], i)
			}
		}()
	}

	for i := range input {
		jobs <- i
	}
	close(jobs)

	wg.Wait()
	return output
}

func IsZeroSlice[T comparable](s []T) bool {
	if len(s) == 0 {
		return true
	}
	for _, v := range s {
		if v != *new(T) { // compare with zero value of T
			return false
		}
	}
	return true
}

func FiatShamirSeed(inputs ...[]byte) int64 {
	h := sha256.New()
	for _, input := range inputs {
		h.Write(input)
	}
	sum := h.Sum(nil)
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func Contains[T comparable](slice []T, value T) bool {
	for _, v := range slice {
		if v == value {
			return true
		}
	}
	return false
}

func BoolToBitmap(bools []bool) []byte {
	if len(bools) == 0 {
		return nil
	}

	bitmap := make([]byte, (len(bools)+7)/8)
	for i, b := range bools {
		if b {
			bitmap[i/8] |= 1 << (i % 8)
		}
	}
	return bitmap
}

func BitmapToBool(bitmap []byte) []bool {
	if len(bitmap) == 0 {
		return nil
	}

	bools := make([]bool, len(bitmap)*8)
	for i, b := range bitmap {
		for j := range 8 {
			bools[i*8+j] = (b & (1 << j)) != 0
		}
	}
	return bools
}

func LogTime(start time.Time, label string, message string) {
	elapsed := time.Since(start)
	log.Info().Str("label", label).
		Str("elapsed", elapsed.String()).
		Msg(message)
}

func LogBytes(label string, size int, message string) {
	log.Info().Str("label", label).
		Int("size_bytes", size).
		Msg(message)
}

func GenerateRandomScalarArry(length int, rng *rand.Rand) []big.Int {
	arr := make([]big.Int, length)
	for i := 0; i < length; i++ {
		arr[i] = *RandScalar()
	}
	return arr
}

func RandScalar() *big.Int {
	scalar := fr.Element{}
	scalar.SetRandom()
	bigScalar := new(big.Int)
	scalar.BigInt(bigScalar)
	return bigScalar
}

func IntToHashedElem(n int) []byte {
	buf := fr.Element{}
	buf.SetInt64(int64(n))
	bytes := buf.Bytes()
	hasher := mimc.NewMiMC()
	hasher.Write(bytes[:])
	return hasher.Sum(nil)
}
