package utils

import "testing"

func TestBitmap(t *testing.T) {
	bools := make([]bool, 10)
	bools[0] = true
	bitmap := BoolToBitmap(bools)
	if len(bitmap) != 2 {
		t.Errorf("Expected bitmap length 1, got %d", len(bitmap))
	}
	for i, b := range bitmap {
		if i == 0 && b != 0b00000001 {
			t.Errorf("Expected bitmap value 0b01010101, got %08b", b)
		} else if i > 0 && b != 0 {
			t.Errorf("Expected bitmap value 0, got %08b at index %d", b, i)
		}
	}

	bools2 := BitmapToBool(bitmap)
	if len(bools2) < len(bools) {
		t.Errorf("Expected bools2 length %d, got %d", len(bools), len(bools2))
	}
	for i, b := range bools {
		if b != bools2[i] {
			t.Errorf("Expected bools[%d] %v, got %v", i, b, bools2[i])
		}
	}

}
