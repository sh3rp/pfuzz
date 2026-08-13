package packet

import (
	"testing"
)

// TestChecksumZero verifies that checksum of an all-zero slice returns 0xFFFF.
func TestChecksumZero(t *testing.T) {
	got := Checksum([]byte{})
	if got != 0xFFFF {
		t.Errorf("Checksum([]) = %04x, want FFFF", got)
	}
}

// TestChecksumEven verifies correct checksum for even-length input.
func TestChecksumEven(t *testing.T) {
	// [0x01, 0x02] -> sum=0x0102, ~0x0102 = 0xFFFFFEFD -> uint16 = 0xFEFD
	got := Checksum([]byte{0x01, 0x02})
	want := uint16(0xFEFD)
	if got != want {
		t.Errorf("Checksum([0x01,0x02]) = %04x, want %04x", got, want)
	}
}

// TestChecksumOdd verifies odd-length data is padded with zero high byte.
func TestChecksumOdd(t *testing.T) {
	// [0xAB] -> padded as 0xAB00, sum=0xAB00, ~0xAB00 = 0x54FF
	got := Checksum([]byte{0xAB})
	want := uint16(0x54FF)
	if got != want {
		t.Errorf("Checksum([0xAB]) = %04x, want %04x", got, want)
	}
}

// TestChecksumRollover verifies carry-around handling.
func TestChecksumRollover(t *testing.T) {
	// Two 16-bit words that sum to > 0xFFFF
	// 0xFFFF + 0xFFFF = 0x1FFFE -> carry: 0xFFFE + 1 = 0xFFFF -> ~0xFFFF = 0x0000
	got := Checksum([]byte{0xFF, 0xFF, 0xFF, 0xFF})
	if got != 0x0000 {
		t.Errorf("Checksum([FFFF,FFFF]) = %04x, want 0000", got)
	}
}

// TestChecksumCorrectness verifies that checksum over a packet with the
// correct checksum already embedded returns 0x0000 (because ^0xFFFF = 0).
func TestChecksumCorrectness(t *testing.T) {
	// Build a known packet and compute its checksum
	// [0x01, 0x02, 0x03, 0x04] -> sum=0x0102+0x0304=0x0406, ~0x0406=0xFBFD
	checksum := Checksum([]byte{0x01, 0x02, 0x03, 0x04})

	// Now compute checksum of the data + the correct checksum
	data := []byte{0x01, 0x02, 0x03, 0x04, byte(checksum >> 8), byte(checksum)}
	got := Checksum(data)
	if got != 0x0000 {
		t.Errorf("Checksum(data+correct) = %04x, want 0000", got)
	}
}
