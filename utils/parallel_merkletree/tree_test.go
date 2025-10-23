package parallelmerkletree

import (
	"bytes"
	"hash"
	"runtime"
	"testing"

	"github.com/consensys/gnark-crypto/accumulator/merkletree"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
)

func TestParallel(t *testing.T) {
	input := [][]byte{{1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}}
	root, path := BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, input, 0, runtime.NumCPU())
	t.Logf("Root hash: %x", root)

	tree := merkletree.New(mimc.NewMiMC())
	tree.SetIndex(0)
	for i := range input {
		tree.Push(input[i])
	}
	// Prove the root
	root2, path2, _, _ := tree.Prove()
	t.Logf("Merkle tree root: %x", root)

	if !bytes.Equal(root, root2) {
		t.Errorf("Root mismatch: expected %x, got %x", root, root2)
	}

	if len(path) != len(path2) {
		t.Errorf("Path length mismatch: expected %d, got %d", len(path), len(path2))
	}
	for i := range path {
		t.Logf("Path element %d: %x", i, path[i])
		t.Logf("Path2 element %d: %x", i, path2[i])
	}

	for i := range path {
		if !bytes.Equal(path[i], path2[i]) {
			t.Errorf("Path element %d mismatch: expected %x, got %x", i, path[i], path2[i])
		}
	}
}

func TestParallelOdd(t *testing.T) {
	input := [][]byte{{1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, {10}}
	root, path := BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, input, 0, runtime.NumCPU())
	t.Logf("Root hash: %x", root)

	tree := merkletree.New(mimc.NewMiMC())
	tree.SetIndex(0)
	for i := range input {
		tree.Push(input[i])
	}
	// Prove the root
	root2, path2, _, _ := tree.Prove()
	t.Logf("Merkle tree root: %x", root)

	if !bytes.Equal(root, root2) {
		t.Errorf("Root mismatch: expected %x, got %x", root, root2)
	}

	if len(path) != len(path2) {
		t.Errorf("Path length mismatch: expected %d, got %d", len(path), len(path2))
	}
	for i := range path {
		t.Logf("Path element %d: %x", i, path[i])
		t.Logf("Path2 element %d: %x", i, path2[i])
	}

	for i := range path {
		if !bytes.Equal(path[i], path2[i]) {
			t.Errorf("Path element %d mismatch: expected %x, got %x", i, path[i], path2[i])
		}
	}
}

func TestSmall(t *testing.T) {
	input := [][]byte{{1}}
	root, path := BuildTreeWithProof(func() hash.Hash {
		return mimc.NewMiMC()
	}, input, 0, runtime.NumCPU())
	t.Logf("Root hash: %x", root)

	tree := merkletree.New(mimc.NewMiMC())
	tree.SetIndex(0)
	for i := range input {
		tree.Push(input[i])
	}
	// Prove the root
	root2, path2, _, _ := tree.Prove()
	t.Logf("Merkle tree root: %x", root)

	if !bytes.Equal(root, root2) {
		t.Errorf("Root mismatch: expected %x, got %x", root, root2)
	}

	if len(path) != len(path2) {
		t.Errorf("Path length mismatch: expected %d, got %d", len(path), len(path2))
	}
	for i := range path {
		t.Logf("Path element %d: %x", i, path[i])
		t.Logf("Path2 element %d: %x", i, path2[i])
	}

	for i := range path {
		if !bytes.Equal(path[i], path2[i]) {
			t.Errorf("Path element %d mismatch: expected %x, got %x", i, path[i], path2[i])
		}
	}
}
