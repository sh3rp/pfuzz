package replay

import (
	"encoding/binary"
	"net"
	"testing"

	"pfuzz/internal/packet"
)

// Helpers to construct strOrInt / strOrUint32 values for Packet fields.
func newStrOrInt(v int) *strOrInt  { return &strOrInt{intVal: v, raw: ""} }
func newStrOrUint32(v uint32) *strOrUint32 {
	return &strOrUint32{uintVal: v, raw: ""}
}

func testSession() *Session {
	return &Session{
		Iface: &net.Interface{
			Index:        1,
			Name:         "test0",
			HardwareAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		},
		Cfg: &Config{},
	}
}

func TestReplayTCPBuildsIPv4Packet(t *testing.T) {
	s := testSession()
	p := &Packet{
		Type:    "tcp",
		SrcIP:   "10.0.0.1",
		DstIP:   "10.0.0.2",
		SrcPort: newStrOrInt(12345),
		DstPort: newStrOrInt(80),
		Seq:     newStrOrUint32(100),
		Flags:   "syn",
		Window:  newStrOrInt(4096),
		ID:      newStrOrInt(123),
	}

	raw, err := s.buildFrame(s.Iface.HardwareAddr, p)
	if err != nil {
		t.Fatalf("buildFrame: %v", err)
	}

	if len(raw) != 40 {
		t.Fatalf("packet length = %d, want 40", len(raw))
	}
	if raw[0] != 0x45 {
		t.Fatalf("first byte = %02x, want IPv4 version/IHL 45", raw[0])
	}
	if raw[9] != packet.IPProtoTCP {
		t.Errorf("IPv4 protocol = %d, want TCP", raw[9])
	}
	if raw[33] != byte(packet.TCPFlagSYN) {
		t.Errorf("TCP flags = %02x, want SYN", raw[33])
	}
}

func TestReplayARPBuildsBroadcastEthernetFrame(t *testing.T) {
	s := testSession()
	p := &Packet{
		Type:     "arp",
		ARPOp:    "request",
		ARPSrcIP: "10.0.0.1",
		ARPDstIP: "10.0.0.2",
	}

	raw, err := s.buildFrame(s.Iface.HardwareAddr, p)
	if err != nil {
		t.Fatalf("buildFrame: %v", err)
	}

	if len(raw) != 42 {
		t.Fatalf("frame length = %d, want 42", len(raw))
	}
	if got := binary.BigEndian.Uint16(raw[12:14]); got != packet.EtherTypeARP {
		t.Errorf("EtherType = %04x, want ARP", got)
	}
	for i := 0; i < 6; i++ {
		if raw[i] != 0xff {
			t.Fatalf("destination MAC = %s, want broadcast", net.HardwareAddr(raw[:6]))
		}
	}
}

func TestReplayRejectsOutOfRangePort(t *testing.T) {
	s := testSession()
	p := &Packet{
		Type:    "tcp",
		SrcIP:   "10.0.0.1",
		DstIP:   "10.0.0.2",
		SrcPort: newStrOrInt(70000),
		DstPort: newStrOrInt(80),
	}

	if _, err := s.buildFrame(s.Iface.HardwareAddr, p); err == nil {
		t.Fatal("buildFrame succeeded with out-of-range tcp_sport")
	}
}
