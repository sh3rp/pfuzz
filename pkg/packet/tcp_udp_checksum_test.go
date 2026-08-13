package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestTCPChecksum(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	tcp := NewTCPHeader(1234, 80, TCPFlagSYN)

	tcpChecksum := TCPChecksum(src, dst, tcp, nil)

	// Store the checksum and verify it validates
	tcp.HeaderChecksum = tcpChecksum
	data := make([]byte, 0, 36)
	data = append(data, src.To4()...)
	data = append(data, dst.To4()...)
	data = append(data, byte(0))
	data = append(data, byte(IPProtoTCP))
	data = append(data, byte(20>>8), byte(20&0xFF))
	data = append(data, tcp.RawBytes()...)
	// When correct checksum is embedded, checksum returns 0x0000 (because ^0xFFFF = 0)
	if got := Checksum(data); got != 0x0000 {
		t.Errorf("TCP checksum validation = %04x, want 0000", got)
	}
}

func TestTCPChecksumWithPayload(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	tcp := NewTCPHeader(1234, 80, TCPFlagACK|TCPFlagPSH)
	payload := []byte{0x48, 0x45, 0x4c, 0x4c, 0x4f}

	tcpChecksum := TCPChecksum(src, dst, tcp, payload)

	// Verify the stored checksum validates correctly
	tcp.HeaderChecksum = tcpChecksum
	data := make([]byte, 0, 36+len(payload))
	data = append(data, src.To4()...)
	data = append(data, dst.To4()...)
	data = append(data, byte(0))
	data = append(data, byte(IPProtoTCP))
	size := 20 + len(payload)
	data = append(data, byte(size>>8), byte(size&0xFF))
	data = append(data, tcp.RawBytes()...)
	data = append(data, payload...)
	if got := Checksum(data); got != 0x0000 {
		t.Errorf("TCP checksum with payload stored = %04x, want 0000", got)
	}
}

func TestUDPChecksum(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	udp := NewUDPHeader(1234, 53, 4)
	payload := []byte{0x00, 0x01, 0x00, 0x01}

	udpChecksum := UDPChecksum(src, dst, udp, payload)

	// Verify the stored checksum validates correctly
	udp.HeaderChecksum = udpChecksum
	data := make([]byte, 0, 36+len(payload))
	data = append(data, src.To4()...)
	data = append(data, dst.To4()...)
	data = append(data, byte(0))
	data = append(data, IPProtoUDP)
	totalLen := uint16(8 + len(payload))
	data = append(data, byte(totalLen>>8), byte(totalLen&0xFF))
	data = append(data, udp.RawBytes()...)
	data = append(data, payload...)
	if got := Checksum(data); got != 0x0000 {
		t.Errorf("UDP checksum stored = %04x, want 0000", got)
	}
}

func TestUDPChecksumZeroPayload(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")
	udp := NewUDPHeader(53, 53, 0)

	checksum := UDPChecksum(src, dst, udp, nil)

	// Verify the stored checksum validates correctly
	udp.HeaderChecksum = checksum
	data := make([]byte, 0, 36)
	data = append(data, src.To4()...)
	data = append(data, dst.To4()...)
	data = append(data, byte(0))
	data = append(data, IPProtoUDP)
	data = append(data, byte(8>>8), byte(8&0xFF))
	data = append(data, udp.RawBytes()...)
	if got := Checksum(data); got != 0x0000 {
		t.Errorf("UDP zero payload stored = %04x, want 0000", got)
	}
}

func TestTCPChecksumDifferentPayloads(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("10.0.0.2")

	tcpA := NewTCPHeader(80, 1234, TCPFlagSYN)
	tcpB := NewTCPHeader(80, 1234, TCPFlagACK)

	checkA := TCPChecksum(src, dst, tcpA, nil)
	checkB := TCPChecksum(src, dst, tcpB, nil)

	// Different flag values should produce different checksums
	if checkA == checkB {
		t.Errorf("TCP checksum should differ for different flags: A=%04x B=%04x", checkA, checkB)
	}
}

func TestOSPFHeaderConsistency(t *testing.T) {
	rid := net.ParseIP("1.1.1.1")
	aid := net.ParseIP("0.0.0.0")

	h := NewOSPFHeader(OSPFTypeHello, rid, aid, 0)
	raw := h.RawBytes()

	if raw[0] != 2 {
		t.Errorf("OSPF Version = %d, want 2", raw[0])
	}
	if raw[1] != OSPFTypeHello {
		t.Errorf("OSPF Type = %d, want %d", raw[1], OSPFTypeHello)
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 24 {
		t.Errorf("OSPF PacketLen = %d, want 24", binary.BigEndian.Uint16(raw[2:4]))
	}
}
