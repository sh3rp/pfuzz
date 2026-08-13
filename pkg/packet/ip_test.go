package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestNewIPHeader(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	h := NewIPHeader(src, dst, IPProtoTCP, 100)

	if h.VersionIHL != 0x45 {
		t.Errorf("VersionIHL = %02x, want 45", h.VersionIHL)
	}
	if h.Protocol != IPProtoTCP {
		t.Errorf("Protocol = %d, want %d", h.Protocol, IPProtoTCP)
	}
	if h.TTL != 64 {
		t.Errorf("TTL = %d, want 64", h.TTL)
	}
	if h.TotalLength != uint16(20+100) {
		t.Errorf("TotalLength = %d, want %d", h.TotalLength, 20+100)
	}
	if h.FlagsFragment != 0x4000 {
		t.Errorf("FlagsFragment = %04x, want 4000", h.FlagsFragment)
	}
}

func TestIPHeaderRawBytes(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	h := NewIPHeader(src, dst, IPProtoUDP, 50)
	h.Identification = 0x1234
	h.TTL = 128
	h.HeaderChecksum = 0xABCD

	raw := h.RawBytes()
	if len(raw) != 20 {
		t.Fatalf("RawBytes length = %d, want 20", len(raw))
	}
	if raw[0] != 0x45 {
		t.Errorf("first byte = %02x, want 45", raw[0])
	}
	if raw[9] != IPProtoUDP {
		t.Errorf("protocol byte = %d, want %d", raw[9], IPProtoUDP)
	}
	if binary.BigEndian.Uint16(raw[2:4]) != uint16(20+50) {
		t.Errorf("total length = %d, want %d", binary.BigEndian.Uint16(raw[2:4]), 20+50)
	}
	if binary.BigEndian.Uint16(raw[4:6]) != 0x1234 {
		t.Errorf("id = %04x, want 1234", binary.BigEndian.Uint16(raw[4:6]))
	}
	if raw[8] != 128 {
		t.Errorf("TTL = %d, want 128", raw[8])
	}
	if binary.BigEndian.Uint16(raw[10:12]) != 0xABCD {
		t.Errorf("checksum = %04x, want ABCD", binary.BigEndian.Uint16(raw[10:12]))
	}
	if !net.IP(raw[12:16]).Equal(src) {
		t.Errorf("src IP = %v, want %v", net.IP(raw[12:16]), src)
	}
	if !net.IP(raw[16:20]).Equal(dst) {
		t.Errorf("dst IP = %v, want %v", net.IP(raw[16:20]), dst)
	}
}

// TestIPChecksumRoundTrip verifies that a corrected IP header validates to 0x0000.
// (When the correct checksum is embedded, the total sum is 0xFFFF, and ^0xFFFF = 0x0000.)
func TestIPChecksumRoundTrip(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	h := NewIPHeader(src, dst, IPProtoICMP, 8)
	h.HeaderChecksum = 0
	raw := h.RawBytes()
	h.HeaderChecksum = Checksum(raw)

	corrected := h.RawBytes()
	if got := Checksum(corrected); got != 0x0000 {
		t.Errorf("Checksum of corrected IP header = %04x, want 0000", got)
	}
}
