package utils

import "fmt"

// returns the permutation for a valid eviction in Path ORAM
func Evict(leafs []int, leaf, treeHeight, z int) []int {
	perm := make([]int, len(leafs)) //track which blocks are used in the eviction path
	for i := range perm {
		perm[i] = -1 //initialize with -1, meaning not used
	}

	// Always evict closes to leaf
	added := 0
	total := 0
	pathLen := len(leafs) / 2
	used := make([]bool, len(leafs))
	for i := 0; i < pathLen; i++ {
		curHeight := treeHeight - added/z - 1
		dummyIndex := -1
		for j := 0; j < len(leafs); j++ {
			if used[j] {
				continue
			}
			if leafs[j] == -1 {
				dummyIndex = j
				continue
			}

			if CheckBelongsInPath(leafs[j], leaf, curHeight, treeHeight) {
				//this block is in the path, so we can evict it
				perm[i] = j

				used[j] = true
				total++
				break
			}
		}
		if perm[i] == -1 && dummyIndex != -1 {
			//if we didn't find a block in the path, use a dummy block
			perm[i] = dummyIndex
			used[dummyIndex] = true
			total++
		}
		if perm[i] == -1 {
			//if we still didn't find a block, panic
			panic(fmt.Sprintf("No block found for eviction at index %d, leaf: %d, dummy: %d", i, leafs[i], dummyIndex))
		}
		added++
	}
	// fill with dummies
	for i := 0; i < len(leafs)/2; i++ {
		if perm[i] == -1 {
			for j := 0; j < len(leafs); j++ {
				if used[j] {
					continue
				}
				if leafs[j] == -1 {
					perm[i] = j
					used[j] = true
					total++
					break
				}
			}
		}
	}
	//stash part
	for i := len(leafs) / 2; i < len(leafs); i++ {
		for j := 0; j < len(leafs); j++ {
			if used[j] {
				continue
			}
			perm[i] = j
			used[j] = true
			total++
			break
		}
	}

	if total != len(leafs) {
		for i, used := range used {
			if !used {
				fmt.Printf("Block %d was not used in eviction path, leaf: %d\n", i, leafs[i])
			}
		}

		panic("Not all blocks were used in the eviction path")
	}

	return perm
}
