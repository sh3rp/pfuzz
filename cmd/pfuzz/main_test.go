package main

import (
	"encoding/binary"
	"net"
	"testing"

	"pfuzz/internal/packet"
)

func TestBuildTCPFrameReturnsIPv4Packet(t *testing.T) {
	*ipSrc = "10.0.0.1"
	*ipDst = "10.0.0.2"
	*ipTTL = 64
	*ipID = 123
	*ipDSCP = 0
	*ipDF = true
	*tcpSport = 12345
	*tcpDport = 80
	*tcpSeq = 100
	*tcpAck = 0
	*tcpFlags = "syn"
	*tcpWindow = 4096
	*tcpPayload = ""

	raw, err := buildTCPFrame(packet.EtherTypeIPv4)
	if err != nil {
		t.Fatalf("buildTCPFrame: %v", err)
	}

	if len(raw) != 40 {
		t.Fatalf("packet length = %d, want 40", len(raw))
	}
	if raw[0] != 0x45 {
		t.Fatalf("first byte = %02x, want IPv4 version/IHL 45", raw[0])
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 40 {
		t.Errorf("IPv4 total length = %d, want 40", binary.BigEndian.Uint16(raw[2:4]))
	}
	if raw[9] != packet.IPProtoTCP {
		t.Errorf("IPv4 protocol = %d, want TCP", raw[9])
	}
	if raw[33] != byte(packet.TCPFlagSYN) {
		t.Errorf("TCP flags = %02x, want SYN", raw[33])
	}
}

func TestBuildARPFrameReturnsEthernetFrame(t *testing.T) {
	*ethDst = ""
	*ethSrc = ""
	*arpSrcMAC = ""
	*arpDstMAC = "00:00:00:00:00:00"
	*arpSrcIP = "10.0.0.1"
	*arpDstIP = "10.0.0.2"
	*arpOp = "request"

	raw, err := buildARPFrame(net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, packet.EtherTypeARP)
	if err != nil {
		t.Fatalf("buildARPFrame: %v", err)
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
