package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestNewOSPFHeader(t *testing.T) {
	rid := net.ParseIP("1.1.1.1")
	aid := net.ParseIP("0.0.0.0")
	h := NewOSPFHeader(OSPFTypeHello, rid, aid, 24)

	if h.Version != 2 {
		t.Errorf("Version = %d, want 2", h.Version)
	}
	if h.Type != OSPFTypeHello {
		t.Errorf("Type = %d, want %d", h.Type, OSPFTypeHello)
	}
	if h.PacketLen != 48 { // 24 + 24
		t.Errorf("PacketLen = %d, want 48", h.PacketLen)
	}
	if h.AuthType != 0 {
		t.Errorf("AuthType = %d, want 0", h.AuthType)
	}
	if h.Checksum != 0 {
		t.Errorf("Checksum = %d, want 0", h.Checksum)
	}

	// RouterID in network byte order: 1.1.1.1 = 0x01010101
	ridBytes := binary.BigEndian.Uint32(rid.To4())
	if h.RouterID != ridBytes {
		t.Errorf("RouterID = %08x, want %08x", h.RouterID, ridBytes)
	}
}

func TestOSPFHeaderRawBytes(t *testing.T) {
	rid := net.ParseIP("1.1.1.1")
	aid := net.ParseIP("10.0.0.0")
	h := NewOSPFHeader(OSPFTypeLSU, rid, aid, 0)
	h.Checksum = 0x1234
	h.AuthType = 1

	raw := h.RawBytes()

	if len(raw) != 24 {
		t.Fatalf("RawBytes length = %d, want 24", len(raw))
	}

	if raw[0] != 2 {
		t.Errorf("Version = %d, want 2", raw[0])
	}
	if raw[1] != OSPFTypeLSU {
		t.Errorf("Type = %d, want %d", raw[1], OSPFTypeLSU)
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 24 {
		t.Errorf("PacketLen = %d, want 24", binary.BigEndian.Uint16(raw[2:4]))
	}
	if binary.BigEndian.Uint32(raw[4:8]) != binary.BigEndian.Uint32(rid.To4()) {
		t.Errorf("RouterID = %08x, want %08x", binary.BigEndian.Uint32(raw[4:8]), binary.BigEndian.Uint32(rid.To4()))
	}
	if binary.BigEndian.Uint32(raw[8:12]) != binary.BigEndian.Uint32(aid.To4()) {
		t.Errorf("AreaID = %08x, want %08x", binary.BigEndian.Uint32(raw[8:12]), binary.BigEndian.Uint32(aid.To4()))
	}
	if binary.BigEndian.Uint16(raw[12:14]) != 0x1234 {
		t.Errorf("Checksum = %04x, want 1234", binary.BigEndian.Uint16(raw[12:14]))
	}
	if binary.BigEndian.Uint16(raw[14:16]) != 1 {
		t.Errorf("AuthType = %d, want 1", binary.BigEndian.Uint16(raw[14:16]))
	}
}

func TestBuildHello(t *testing.T) {
	mask := net.ParseIP("255.255.255.0")

	h := &OSPFHelloBody{
		NetworkMask:   mask,
		HelloInterval: 10,
		Options:       0x02,
		RouterPri:     1,
		RouterDeadInt: 40,
		DR:            net.ParseIP("0.0.0.0"),
		FDR:           net.ParseIP("0.0.0.0"),
		Neighbors:     []net.IP{},
	}

	raw := BuildHello(h)

	if len(raw) != 20 {
		t.Fatalf("BuildHello length = %d, want 20", len(raw))
	}

	// Network mask
	if !net.IP(raw[0:4]).Equal(mask) {
		t.Errorf("NetworkMask = %v, want %v", net.IP(raw[0:4]), mask)
	}

	// Hello interval
	if binary.BigEndian.Uint16(raw[4:6]) != 10 {
		t.Errorf("HelloInterval = %d, want 10", binary.BigEndian.Uint16(raw[4:6]))
	}

	// Options
	if raw[6] != 0x02 {
		t.Errorf("Options = %02x, want 02", raw[6])
	}

	// Priority
	if raw[7] != 1 {
		t.Errorf("RouterPri = %d, want 1", raw[7])
	}

	// Dead interval
	if binary.BigEndian.Uint32(raw[8:12]) != 40 {
		t.Errorf("RouterDeadInt = %d, want 40", binary.BigEndian.Uint32(raw[8:12]))
	}

}

func TestBuildHelloWithNeighbors(t *testing.T) {
	mask := net.ParseIP("255.255.255.0")
	n1 := net.ParseIP("2.2.2.2")
	n2 := net.ParseIP("3.3.3.3")

	h := &OSPFHelloBody{
		NetworkMask:   mask,
		HelloInterval: 10,
		Options:       0x02,
		RouterPri:     1,
		RouterDeadInt: 40,
		DR:            net.ParseIP("0.0.0.0"),
		FDR:           net.ParseIP("0.0.0.0"),
		Neighbors:     []net.IP{n1, n2},
	}

	raw := BuildHello(h)

	if len(raw) != 28 { // 20 + 2*4
		t.Fatalf("BuildHello length = %d, want 28", len(raw))
	}

	// Neighbor 1
	if !net.IP(raw[20:24]).Equal(n1) {
		t.Errorf("Neighbor[0] = %v, want %v", net.IP(raw[20:24]), n1)
	}

	// Neighbor 2
	if !net.IP(raw[24:28]).Equal(n2) {
		t.Errorf("Neighbor[1] = %v, want %v", net.IP(raw[24:28]), n2)
	}
}

func TestBuildDBD(t *testing.T) {
	d := &OSPFDBDBody{
		InterfaceMTU: 1500,
		Options:      0x02,
		Flags:        0x06, // I, M, MS
		IDD:          12345,
	}

	raw := BuildDBD(d)

	if len(raw) != 8 {
		t.Fatalf("BuildDBD length = %d, want 8", len(raw))
	}

	if binary.BigEndian.Uint16(raw[0:2]) != 1500 {
		t.Errorf("MTU = %d, want 1500", binary.BigEndian.Uint16(raw[0:2]))
	}
	if raw[2] != 0x02 {
		t.Errorf("Options = %02x, want 02", raw[2])
	}
	if raw[3] != 0x06 {
		t.Errorf("Flags = %02x, want 06", raw[3])
	}
	if binary.BigEndian.Uint32(raw[4:8]) != 12345 {
		t.Errorf("IDD = %d, want 12345", binary.BigEndian.Uint32(raw[4:8]))
	}
}

func TestBuildLSA(t *testing.T) {
	lsa := &OSPFLSA{
		LSAge:             300,
		Options:           0x02,
		LSType:            1,
		LinkStateID:       net.ParseIP("10.0.0.0"),
		AdvertisingRouter: binary.BigEndian.Uint32(net.ParseIP("1.1.1.1").To4()),
		SeqNum:            0x80000001,
		Checksum:          0xABCD,
		Length:            36,
	}

	raw := BuildLSA(lsa)

	if len(raw) != 20 {
		t.Fatalf("BuildLSA length = %d, want 20", len(raw))
	}

	if binary.BigEndian.Uint16(raw[0:2]) != 300 {
		t.Errorf("LSAge = %d, want 300", binary.BigEndian.Uint16(raw[0:2]))
	}
	if raw[2] != 0x02 {
		t.Errorf("Options = %02x, want 02", raw[2])
	}
	if raw[3] != 1 {
		t.Errorf("LSType = %d, want 1", raw[3])
	}
	if !net.IP(raw[4:8]).Equal(net.ParseIP("10.0.0.0")) {
		t.Errorf("LinkStateID = %v, want 10.0.0.0", net.IP(raw[4:8]))
	}
	if binary.BigEndian.Uint32(raw[8:12]) != binary.BigEndian.Uint32(net.ParseIP("1.1.1.1").To4()) {
		t.Errorf("AdvRouter = %08x, want %08x", binary.BigEndian.Uint32(raw[8:12]), binary.BigEndian.Uint32(net.ParseIP("1.1.1.1").To4()))
	}
	if binary.BigEndian.Uint32(raw[12:16]) != 0x80000001 {
		t.Errorf("SeqNum = %08x, want 80000001", binary.BigEndian.Uint32(raw[12:16]))
	}
	if binary.BigEndian.Uint16(raw[16:18]) != 0xABCD {
		t.Errorf("Checksum = %04x, want ABCD", binary.BigEndian.Uint16(raw[16:18]))
	}
	if binary.BigEndian.Uint16(raw[18:20]) != 36 {
		t.Errorf("Length = %d, want 36", binary.BigEndian.Uint16(raw[18:20]))
	}
}
