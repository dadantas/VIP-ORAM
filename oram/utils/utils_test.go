package utils

import (
	"testing"
)

func TestGetPath(t *testing.T) {
	height := 4
	leafIndex := 3
	expected := []int{10, 4, 1, 0}
	path := GetPathFromLeafIndex(leafIndex, height)
	if len(path) != height {
		t.Errorf("Expected path length %d, got %d", height, len(path))
	}
	for i := 0; i < height; i++ {
		if path[i] != expected[i] {
			t.Errorf("Expected path[%d] = %d, got %d", i, expected[i], path[i])
		}
	}
	t.Logf("Path for leaf index %d at height %d: %v", leafIndex, height, path)
}

// 0
// 1	2
// 3	4	5	6
// 7	8	9	10	11	12	13	14
// 15	16	17	18	19	20	21	22	23	24	25	26	27	28	29	30
func TestGetValidSubPath(t *testing.T) {
	treeHeight := 4
	pos := 5
	curHeight := 2
	validLeaf := GetValidSubPath(treeHeight, curHeight, pos)

	// valid leaf should be [24, 27]
	if validLeaf < 8 || validLeaf > 12 {
		t.Errorf("Expected valid leaf to be in range [8, 12), got %d", validLeaf)
	}

	pos = 30
	curHeight = 4
	validLeaf = GetValidSubPath(treeHeight, curHeight, pos)
	if validLeaf != 15 {
		t.Errorf("Expected valid leaf to be 15 for position 30, got %d", validLeaf)
	}
}
