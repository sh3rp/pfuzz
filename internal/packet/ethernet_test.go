package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildEthernetHeader(t *testing.T) {
	dst := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	src := net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}

	h := &EthernetHeader{
		DstMAC: dst,
		SrcMAC: src,
		Type:   EtherTypeIPv4,
	}

	raw := BuildEthernetHeader(h)

	if len(raw) != 14 {
		t.Fatalf("length = %d, want 14", len(raw))
	}

	// Check destination MAC
	for i := 0; i < 6; i++ {
		if raw[i] != dst[i] {
			t.Errorf("dstMAC[%d] = %02x, want %02x", i, raw[i], dst[i])
		}
	}

	// Check source MAC
	for i := 0; i < 6; i++ {
		if raw[i+6] != src[i] {
			t.Errorf("srcMAC[%d] = %02x, want %02x", i, raw[i+6], src[i])
		}
	}

	// Check EtherType (network byte order)
	if binary.BigEndian.Uint16(raw[12:14]) != EtherTypeIPv4 {
		t.Errorf("EtherType = %04x, want %04x", binary.BigEndian.Uint16(raw[12:14]), EtherTypeIPv4)
	}
}

func TestBuildEthernetHeaderBroadcast(t *testing.T) {
	broadcast := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	src := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}

	h := &EthernetHeader{
		DstMAC: broadcast,
		SrcMAC: src,
		Type:   EtherTypeARP,
	}

	raw := BuildEthernetHeader(h)

	// Verify broadcast
	for i := 0; i < 6; i++ {
		if raw[i] != 0xff {
			t.Errorf("broadcast[%d] = %02x, want ff", i, raw[i])
		}
	}

	if binary.BigEndian.Uint16(raw[12:14]) != EtherTypeARP {
		t.Errorf("EtherType = %04x, want %04x", binary.BigEndian.Uint16(raw[12:14]), EtherTypeARP)
	}
}

func TestBuildEthernetHeaderIPv6(t *testing.T) {
	dst := net.HardwareAddr{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}
	src := net.HardwareAddr{0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}

	h := &EthernetHeader{
		DstMAC: dst,
		SrcMAC: src,
		Type:   EtherTypeIPv6,
	}

	raw := BuildEthernetHeader(h)

	if binary.BigEndian.Uint16(raw[12:14]) != EtherTypeIPv6 {
		t.Errorf("EtherType = %04x, want %04x", binary.BigEndian.Uint16(raw[12:14]), EtherTypeIPv6)
	}
}
