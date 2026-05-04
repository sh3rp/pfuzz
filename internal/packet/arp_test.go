package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildARP(t *testing.T) {
	senderMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	targetMAC := net.HardwareAddr{0x11, 0x22, 0x33, 0x44, 0x55, 0x66}
	senderIP := net.ParseIP("10.0.0.1")
	targetIP := net.ParseIP("10.0.0.2")

	a := &ARPHeader{
		HardwareType:  1,
		ProtocolType:  0x0800,
		HardwareLen:   6,
		ProtocolLen:   4,
		Operation:     ARPOpRequest,
		SenderMAC:     senderMAC,
		SenderIP:      senderIP,
		TargetMAC:     targetMAC,
		TargetIP:      targetIP,
	}

	raw := BuildARP(a)

	if len(raw) != 28 {
		t.Fatalf("BuildARP length = %d, want 28", len(raw))
	}

	// Hardware type (network byte order)
	if binary.BigEndian.Uint16(raw[0:2]) != 1 {
		t.Errorf("HardwareType = %d, want 1", binary.BigEndian.Uint16(raw[0:2]))
	}

	// Protocol type
	if binary.BigEndian.Uint16(raw[2:4]) != 0x0800 {
		t.Errorf("ProtocolType = %04x, want 0800", binary.BigEndian.Uint16(raw[2:4]))
	}

	// Hardware len
	if raw[4] != 6 {
		t.Errorf("HardwareLen = %d, want 6", raw[4])
	}

	// Protocol len
	if raw[5] != 4 {
		t.Errorf("ProtocolLen = %d, want 4", raw[5])
	}

	// Operation
	if binary.BigEndian.Uint16(raw[6:8]) != ARPOpRequest {
		t.Errorf("Operation = %d, want %d", binary.BigEndian.Uint16(raw[6:8]), ARPOpRequest)
	}

	// Sender MAC
	for i := 0; i < 6; i++ {
		if raw[8+i] != senderMAC[i] {
			t.Errorf("SenderMAC[%d] = %02x, want %02x", i, raw[8+i], senderMAC[i])
		}
	}

	// Sender IP
	if !net.IP(raw[14:18]).Equal(senderIP) {
		t.Errorf("SenderIP = %v, want %v", net.IP(raw[14:18]), senderIP)
	}

	// Target MAC
	for i := 0; i < 6; i++ {
		if raw[18+i] != targetMAC[i] {
			t.Errorf("TargetMAC[%d] = %02x, want %02x", i, raw[18+i], targetMAC[i])
		}
	}

	// Target IP
	if !net.IP(raw[24:28]).Equal(targetIP) {
		t.Errorf("TargetIP = %v, want %v", net.IP(raw[24:28]), targetIP)
	}
}

func TestBuildARPReply(t *testing.T) {
	senderMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	targetMAC := net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	senderIP := net.ParseIP("10.0.0.1")
	targetIP := net.ParseIP("10.0.0.2")

	a := &ARPHeader{
		HardwareType:  1,
		ProtocolType:  0x0800,
		HardwareLen:   6,
		ProtocolLen:   4,
		Operation:     ARPOpReply,
		SenderMAC:     senderMAC,
		SenderIP:      senderIP,
		TargetMAC:     targetMAC,
		TargetIP:      targetIP,
	}

	raw := BuildARP(a)

	if binary.BigEndian.Uint16(raw[6:8]) != ARPOpReply {
		t.Errorf("Operation = %d, want %d", binary.BigEndian.Uint16(raw[6:8]), ARPOpReply)
	}
}
