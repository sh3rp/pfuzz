package packet

import (
	"encoding/binary"
	"testing"
)

func TestNewICMPEchoRequest(t *testing.T) {
	h := NewICMPEchoRequest(1234, 5678)

	if h.Type != ICMPTypeEchoRequest {
		t.Errorf("Type = %d, want %d", h.Type, ICMPTypeEchoRequest)
	}
	if h.Code != 0 {
		t.Errorf("Code = %d, want 0", h.Code)
	}
	if h.Identifier != 1234 {
		t.Errorf("Identifier = %d, want 1234", h.Identifier)
	}
	if h.SeqNum != 5678 {
		t.Errorf("SeqNum = %d, want 5678", h.SeqNum)
	}
}

func TestNewICMPEchoReply(t *testing.T) {
	h := NewICMPEchoRequest(0, 0)

	if h.Type != ICMPTypeEchoRequest {
		t.Errorf("Type = %d, want %d", h.Type, ICMPTypeEchoRequest)
	}
}

func TestICMPHeaderRawBytes(t *testing.T) {
	h := &ICMPHeader{
		Type:         ICMPTypeDestUnreach,
		Code:         3,
		Checksum:     0x1234,
		Identifier:   1234,
		SeqNum:       5678,
	}

	raw := h.RawBytes()

	if len(raw) != 8 {
		t.Fatalf("RawBytes length = %d, want 8", len(raw))
	}

	if raw[0] != ICMPTypeDestUnreach {
		t.Errorf("Type = %d, want %d", raw[0], ICMPTypeDestUnreach)
	}
	if raw[1] != 3 {
		t.Errorf("Code = %d, want 3", raw[1])
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 0x1234 {
		t.Errorf("Checksum = %04x, want 1234", binary.BigEndian.Uint16(raw[2:4]))
	}
	if binary.BigEndian.Uint16(raw[4:6]) != 1234 {
		t.Errorf("Identifier = %d, want 1234", binary.BigEndian.Uint16(raw[4:6]))
	}
	if binary.BigEndian.Uint16(raw[6:8]) != 5678 {
		t.Errorf("SeqNum = %d, want 5678", binary.BigEndian.Uint16(raw[6:8]))
	}
}

func TestICMPHeaderRawBytesEchoRequest(t *testing.T) {
	h := NewICMPEchoRequest(42, 1)
	raw := h.RawBytes()

	if raw[0] != ICMPTypeEchoRequest {
		t.Errorf("Type = %d, want %d", raw[0], ICMPTypeEchoRequest)
	}
	if binary.BigEndian.Uint16(raw[4:6]) != 42 {
		t.Errorf("Identifier = %d, want 42", binary.BigEndian.Uint16(raw[4:6]))
	}
	if binary.BigEndian.Uint16(raw[6:8]) != 1 {
		t.Errorf("SeqNum = %d, want 1", binary.BigEndian.Uint16(raw[6:8]))
	}
}
