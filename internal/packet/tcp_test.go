package packet

import (
	"encoding/binary"
	"testing"
)

func TestNewTCPHeader(t *testing.T) {
	h := NewTCPHeader(1234, 80, TCPFlagSYN)

	if h.SrcPort != 1234 {
		t.Errorf("SrcPort = %d, want 1234", h.SrcPort)
	}
	if h.DstPort != 80 {
		t.Errorf("DstPort = %d, want 80", h.DstPort)
	}
	if h.DataOffset != 5 {
		t.Errorf("DataOffset = %d, want 5", h.DataOffset)
	}
	if h.Flags != TCPFlagSYN {
		t.Errorf("Flags = %03x, want %03x", h.Flags, TCPFlagSYN)
	}
	if h.Window != 65535 {
		t.Errorf("Window = %d, want 65535", h.Window)
	}
}

func TestTCPHeaderRawBytes(t *testing.T) {
	h := NewTCPHeader(0x1234, 0x0050, TCPFlagSYN|TCPFlagACK)
	h.SeqNum = 0xDEADBEEF
	h.AckNum = 0xCAFEBABE
	h.Window = 0xFFFF
	h.HeaderChecksum = 0x1234

	raw := h.RawBytes()

	if len(raw) != 20 {
		t.Fatalf("RawBytes length = %d, want 20", len(raw))
	}

	if binary.BigEndian.Uint16(raw[0:2]) != 0x1234 {
		t.Errorf("SrcPort = %04x, want 1234", binary.BigEndian.Uint16(raw[0:2]))
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 0x0050 {
		t.Errorf("DstPort = %04x, want 0050", binary.BigEndian.Uint16(raw[2:4]))
	}
	if binary.BigEndian.Uint32(raw[4:8]) != 0xDEADBEEF {
		t.Errorf("SeqNum = %08x, want DEADBEEF", binary.BigEndian.Uint32(raw[4:8]))
	}
	if binary.BigEndian.Uint32(raw[8:12]) != 0xCAFEBABE {
		t.Errorf("AckNum = %08x, want CAFEBABE", binary.BigEndian.Uint32(raw[8:12]))
	}
	if raw[12] != byte(5<<4) {
		t.Errorf("DataOffset byte = %02x, want %02x", raw[12], byte(5<<4))
	}
	if raw[13] != byte(TCPFlagSYN|TCPFlagACK) {
		t.Errorf("Flags = %02x, want %02x", raw[13], byte(TCPFlagSYN|TCPFlagACK))
	}
	if binary.BigEndian.Uint16(raw[14:16]) != 0xFFFF {
		t.Errorf("Window = %04x, want FFFF", binary.BigEndian.Uint16(raw[14:16]))
	}
	if binary.BigEndian.Uint16(raw[16:18]) != 0x1234 {
		t.Errorf("Checksum = %04x, want 1234", binary.BigEndian.Uint16(raw[16:18]))
	}
}

func TestTCPFlags(t *testing.T) {
	flags := TCPFlagFIN | TCPFlagRST | TCPFlagURG
	h := NewTCPHeader(0, 0, flags)

	if h.Flags != flags {
		t.Errorf("Flags = %04x, want %04x", h.Flags, flags)
	}
}

func TestTCPHeaderAllFlags(t *testing.T) {
	all := TCPFlagFIN | TCPFlagSYN | TCPFlagRST | TCPFlagPSH | TCPFlagACK | TCPFlagURG | TCPFlagECE | TCPFlagCWR
	h := NewTCPHeader(0, 0, all)

	if h.Flags != all {
		t.Errorf("All flags = %04x, want %04x", h.Flags, all)
	}
}
