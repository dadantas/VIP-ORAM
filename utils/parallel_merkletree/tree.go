package parallelmerkletree

import (
	"hash"
	"sync"
)

func BuildTreeWithProof(hConstructor func() hash.Hash, leaves [][]byte, targetIndex int, maxWorkers int) ([]byte, [][]byte) {
	if len(leaves) == 0 || targetIndex < 0 || targetIndex >= len(leaves) {
		return nil, nil
	}

	n := len(leaves)
	nodes := make([][]byte, n)
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxWorkers)

	// Hash leaves in parallel, limited by maxWorkers
	for i := range leaves {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			hasher := hConstructor()
			nodes[i] = leafSum(hasher, leaves[i])
		}(i)
	}
	wg.Wait()

	proof := make([][]byte, 0)
	//push the target data
	proof = append(proof, leaves[targetIndex])

	// Reduce in levels and collect proof nodes
	index := targetIndex
	for len(nodes) > 1 {
		nextLevelSize := (len(nodes) + 1) / 2
		nextLevel := make([][]byte, nextLevelSize)
		wg = sync.WaitGroup{}
		sem = make(chan struct{}, maxWorkers)

		for i := 0; i < len(nodes)/2; i++ {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				hasher := hConstructor()
				nextLevel[i] = nodeSum(hasher, nodes[2*i], nodes[2*i+1])
			}(i)
		}

		// Handle odd node
		if len(nodes)%2 == 1 {
			nextLevel[nextLevelSize-1] = nodes[len(nodes)-1]
		}
		wg.Wait()

		// Collect proof hash
		siblingIndex := 0
		if index%2 == 0 {
			siblingIndex = index + 1
		} else {
			siblingIndex = index - 1
		}

		if siblingIndex < len(nodes) {
			proof = append(proof, nodes[siblingIndex])
		}

		// Move to next level
		index /= 2
		nodes = nextLevel
	}

	return nodes[0], proof
}

// sum returns the hash of the input data using the specified algorithm.
func sum(h hash.Hash, data ...[]byte) []byte {

	h.Reset()

	for _, d := range data {
		// the Hash interface specifies that Write never returns an error
		_, err := h.Write(d)
		if err != nil {
			panic(err)
		}
	}
	return h.Sum(nil)
}

// leafSum returns the hash created from data inserted to form a leaf. Leaf
// sums are calculated using:
//
//	Hash(0x00 || data)
func leafSum(h hash.Hash, data []byte) []byte {

	//return sum(h, leafHashPrefix, data)
	return sum(h, data)
}

// nodeSum returns the hash created from two sibling nodes being combined into
// a parent node. Node sums are calculated using:
//
//	Hash(0x01 || left sibling sum || right sibling sum)
func nodeSum(h hash.Hash, a, b []byte) []byte {
	//return sum(h, nodeHashPrefix, a, b)
	return sum(h, a, b)
}
