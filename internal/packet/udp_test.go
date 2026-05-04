package packet

import (
	"encoding/binary"
	"testing"
)

func TestNewUDPHeader(t *testing.T) {
	h := NewUDPHeader(1234, 53, 10)

	if h.SrcPort != 1234 {
		t.Errorf("SrcPort = %d, want 1234", h.SrcPort)
	}
	if h.DstPort != 53 {
		t.Errorf("DstPort = %d, want 53", h.DstPort)
	}
	if h.Length != 18 { // 8 (header) + 10 (payload)
		t.Errorf("Length = %d, want 18", h.Length)
	}
}

func TestNewUDPHeaderZeroPayload(t *testing.T) {
	h := NewUDPHeader(0, 0, 0)

	if h.Length != 8 {
		t.Errorf("Length = %d, want 8 (header only)", h.Length)
	}
}

func TestUDPHeaderRawBytes(t *testing.T) {
	h := &UDPHeader{
		SrcPort:      0x1234,
		DstPort:      0x0050,
		Length:       28,
		HeaderChecksum: 0xABCD,
	}

	raw := h.RawBytes()

	if len(raw) != 8 {
		t.Fatalf("RawBytes length = %d, want 8", len(raw))
	}

	if binary.BigEndian.Uint16(raw[0:2]) != 0x1234 {
		t.Errorf("SrcPort = %04x, want 1234", binary.BigEndian.Uint16(raw[0:2]))
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 0x0050 {
		t.Errorf("DstPort = %04x, want 0050", binary.BigEndian.Uint16(raw[2:4]))
	}
	if binary.BigEndian.Uint16(raw[4:6]) != 28 {
		t.Errorf("Length = %d, want 28", binary.BigEndian.Uint16(raw[4:6]))
	}
	if binary.BigEndian.Uint16(raw[6:8]) != 0xABCD {
		t.Errorf("Checksum = %04x, want ABCD", binary.BigEndian.Uint16(raw[6:8]))
	}
}
