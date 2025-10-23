package utils

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/big"

	crand "crypto/rand"
)

// int[] getPathFromLeafIndex(int leafIndex, int height) {
//     int[] path = new int[height];
//     int index = leafIndex + (int) Math.pow(2, height-1) - 1;
//     for (int i = 0; i < height; i++) {
//         path[i] = index;
//         index = (index - 1) / 2;
//     }
//     return path;
// }

func GetPathFromLeafIndex(leafIndex, height int) []int {
	path := make([]int, height)
	index := leafIndex + (1 << (height - 1)) - 1 // 2^(height-1) is the same as 1 << (height - 1)
	for i := 0; i < height; i++ {
		path[i] = index
		index = (index - 1) / 2
	}
	return path
}

// GetValidSubPath returns a valid path for the given tree height, current height, and position.
func GetValidSubPath(treeHeight, curHeight, pos int) int {
	posLeaf := 0
	if curHeight > 0 {
		posLeaf = pos - 1<<(curHeight) + 1
	}
	if curHeight == treeHeight-1 {
		return posLeaf // If we are at the last height, return the position leaf directly
	}
	min := (1 << (treeHeight - curHeight - 1)) * posLeaf
	max := min + 1<<(treeHeight-curHeight-1) // Get the maximum leaf index for the current height
	randRange := big.NewInt(int64(max - min))
	n, err := crand.Int(crand.Reader, randRange)
	if err != nil {
		panic(err)
	}
	validLeaf := int(n.Int64()) + min // random leaf in the range [min, max)

	if validLeaf < 0 || validLeaf >= (1<<treeHeight) {
		panic(fmt.Sprintf("Generated leaf %d is out of bounds for tree height %d", validLeaf, treeHeight))
	}

	path := GetPathFromLeafIndex(validLeaf, treeHeight)
	ok := false
	for i := range path {
		if path[i] == pos {
			ok = true
			break
		}
	}
	if !ok {
		panic(fmt.Sprintf("Generated leaf %d does not contain position %d in its path %v", validLeaf, pos, path))
	}

	return validLeaf
}

func GenRandLeaf(treeHeight int) int {
	max := big.NewInt(1 << (treeHeight - 1))
	n, err := crand.Int(crand.Reader, max)
	if err != nil {
		panic(err)
	}
	return int(n.Int64())
}

func GenRandLeafInPath(treeHeight int, height int, path int) int {
	leaf := GenRandLeaf(treeHeight)
	//set bits before height to the same as path
	for i := 0; i < height+1; i++ {
		leaf = (leaf & ^(1 << (treeHeight - 1 - i))) | (path & (1 << (treeHeight - 1 - i)))
	}

	return leaf
}

// CheckBelongsInPath checks if a leaf belongs to a given path at a specific height in the tree.
// Height is counted from the root and starts from 0.
// For example, if the tree height is 4, the path is 6 (0110), and the leaf is 5 (0101),
// then at height 1 (the second level from the root), the leaf 5 belongs to the path 6.
func CheckBelongsInPath(leaf int, path int, height int, treeHeight int) bool {
	for i := 0; i < height+1; i++ {
		if path&(1<<(treeHeight-1-i)) != leaf&(1<<(treeHeight-1-i)) {
			return false
		}
	}
	return true
}

func GetMetadataBytes(leaf int, address int) []byte {
	buf := new(bytes.Buffer)
	err := binary.Write(buf, binary.LittleEndian, int64(leaf))
	if err != nil {
		panic(err)
	}

	b := buf.Bytes()

	// Ensure b is at most 8 bytes

	abuf := new(bytes.Buffer)
	err = binary.Write(abuf, binary.LittleEndian, int64(address))
	if err != nil {
		panic(err)
	}
	b2 := abuf.Bytes()
	b = append(b, b2...)

	// pad with 1s 8 bytes at the beginning
	padded := make([]byte, 8+len(b))
	for i := range 8 {
		padded[i] = 0xFF
	}
	copy(padded[8:], b)

	return padded
}

func FromMetadataBytes(b []byte) (int, int) {
	if len(b) < 16 {
		panic("Metadata bytes must be at least 16 bytes long")
	}

	var leaf, address int64
	buf := bytes.NewBuffer(b[8:16])
	err := binary.Read(buf, binary.LittleEndian, &leaf)
	if err != nil {
		panic(err)
	}

	buf2 := bytes.NewBuffer(b[16:24])
	err = binary.Read(buf2, binary.LittleEndian, &address)
	if err != nil {
		panic(err)
	}

	return int(leaf), int(address)
}

func SubsetToBoolMap(subset []int, n int) []bool {
	bitmap := make([]bool, n)
	for _, id := range subset {
		if id >= 0 && id < n {
			bitmap[id] = true
		}
	}
	return bitmap
}
