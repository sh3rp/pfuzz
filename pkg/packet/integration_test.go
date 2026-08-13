package packet

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestBuildFullTCPPacket(t *testing.T) {
	// Build a complete TCP packet: Ethernet + IP + TCP header (no payload)
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11}
	dstMAC := net.HardwareAddr{0x22, 0x33, 0x44, 0x55, 0x66, 0x77}

	srcIP := net.ParseIP("10.0.0.1")
	dstIP := net.ParseIP("10.0.0.2")

	tcp := &TCPHeader{
		SrcPort:    12345,
		DstPort:    80,
		SeqNum:     1000,
		AckNum:     0,
		DataOffset: 5,
		Flags:      TCPFlagSYN,
		Window:     65535,
	}
	tcp.HeaderChecksum = TCPChecksum(srcIP, dstIP, tcp, nil)

	tcpBody := tcp.RawBytes()

	ip := NewIPHeader(srcIP, dstIP, IPProtoTCP, len(tcpBody))
	ip.TTL = 64
	ip.HeaderChecksum = Checksum(ip.RawBytes())

	ipBody := ip.RawBytes()

	eth := &EthernetHeader{
		DstMAC: dstMAC,
		SrcMAC: srcMAC,
		Type:   EtherTypeIPv4,
	}

	frame := append(BuildEthernetHeader(eth), append(ipBody, tcpBody...)...)

	// Verify total length
	if len(frame) != 14+20+20 {
		t.Fatalf("Frame size = %d, want %d", len(frame), 14+20+20)
	}

	// Verify IP header total length matches actual payload
	ipTotalLen := binary.BigEndian.Uint16(ipBody[2:4])
	if ipTotalLen != uint16(20+len(tcpBody)) {
		t.Errorf("IP TotalLength = %d, want %d", ipTotalLen, 20+len(tcpBody))
	}
}

func TestBuildFullUDPPacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11}
	dstMAC := net.HardwareAddr{0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	srcIP := net.ParseIP("10.0.0.1")
	dstIP := net.ParseIP("10.0.0.2")

	udp := NewUDPHeader(54321, 53, 4)
	payload := []byte{0x00, 0x01, 0x00, 0x01}
	udp.HeaderChecksum = UDPChecksum(srcIP, dstIP, udp, payload)

	udpBody := append(udp.RawBytes(), payload...)

	ip := NewIPHeader(srcIP, dstIP, IPProtoUDP, len(udpBody))
	ip.TTL = 64
	ip.HeaderChecksum = Checksum(ip.RawBytes())

	ipBody := ip.RawBytes()

	eth := &EthernetHeader{
		DstMAC: dstMAC,
		SrcMAC: srcMAC,
		Type:   EtherTypeIPv4,
	}

	frame := append(BuildEthernetHeader(eth), append(ipBody, udpBody...)...)

	// Verify total length
	expected := 14 + 20 + 8 + 4
	if len(frame) != expected {
		t.Fatalf("Frame size = %d, want %d", len(frame), expected)
	}

	// Verify UDP length field
	_ = 14 + 20 // offset calculation (14 eth + 20 ip)
	udpLen := binary.BigEndian.Uint16(udpBody[4:6])
	if udpLen != uint16(8+len(payload)) {
		t.Errorf("UDP Length = %d, want %d", udpLen, 8+len(payload))
	}
}

func TestBuildFullICMPPacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11}
	dstMAC := net.HardwareAddr{0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	srcIP := net.ParseIP("10.0.0.1")
	dstIP := net.ParseIP("10.0.0.2")

	icmp := &ICMPHeader{
		Type:       ICMPTypeEchoRequest,
		Code:       0,
		Identifier: 42,
		SeqNum:     1,
	}
	raw := icmp.RawBytes()
	raw[2] = 0
	raw[3] = 0
	full := append(raw, []byte("HELLO")...)
	icmp.Checksum = Checksum(full)
	icmpBody := append(icmp.RawBytes(), full[8:]...)

	ip := NewIPHeader(srcIP, dstIP, IPProtoICMP, len(icmpBody))
	ip.TTL = 64
	ip.HeaderChecksum = Checksum(ip.RawBytes())

	ipBody := ip.RawBytes()

	eth := &EthernetHeader{
		DstMAC: dstMAC,
		SrcMAC: srcMAC,
		Type:   EtherTypeIPv4,
	}

	frame := append(BuildEthernetHeader(eth), append(ipBody, icmpBody...)...)

	// Verify ICMP type is correct
	icmpPayloadStart := 14 + 20
	if frame[icmpPayloadStart] != ICMPTypeEchoRequest {
		t.Errorf("ICMP type = %d, want %d", frame[icmpPayloadStart], ICMPTypeEchoRequest)
	}
}

func TestBuildFullARPPacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11}
	dstMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	srcIP := net.ParseIP("10.0.0.1")
	dstIP := net.ParseIP("10.0.0.2")

	arp := &ARPHeader{
		HardwareType:  1,
		ProtocolType:  0x0800,
		HardwareLen:   6,
		ProtocolLen:   4,
		Operation:     ARPOpRequest,
		SenderMAC:     srcMAC,
		SenderIP:      srcIP,
		TargetMAC:     net.HardwareAddr{0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
		TargetIP:      dstIP,
	}

	arpBody := BuildARP(arp)

	eth := &EthernetHeader{
		DstMAC: dstMAC,
		SrcMAC: srcMAC,
		Type:   EtherTypeARP,
	}

	frame := append(BuildEthernetHeader(eth), arpBody...)

	// Verify total length
	expected := 14 + 28
	if len(frame) != expected {
		t.Fatalf("Frame size = %d, want %d", len(frame), expected)
	}
}

func TestBuildOSPFPacket(t *testing.T) {
	srcMAC := net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11}
	dstMAC := net.HardwareAddr{0x22, 0x33, 0x44, 0x55, 0x66, 0x77}
	srcIP := net.ParseIP("10.0.0.1")
	dstIP := net.ParseIP("10.0.0.2")
	rid := net.ParseIP("1.1.1.1")

	mask := net.ParseIP("255.255.255.0")
	hello := &OSPFHelloBody{
		NetworkMask:   mask,
		HelloInterval: 10,
		Options:       0x02,
		RouterPri:     1,
		RouterDeadInt: 40,
		DR:            net.ParseIP("0.0.0.0"),
		FDR:           net.ParseIP("0.0.0.0"),
		Neighbors:     []net.IP{},
	}
	body := BuildHello(hello)

	ospf := NewOSPFHeader(OSPFTypeHello, rid, net.ParseIP("0.0.0.0"), len(body))
	fullPacket := append(ospf.RawBytes(), body...)
	ospf.Checksum = Checksum(fullPacket)

	ospfBody := append(ospf.RawBytes(), body...)

	ip := NewIPHeader(srcIP, dstIP, 89, len(ospfBody)) // OSPF protocol number
	ip.TTL = 1
	ip.HeaderChecksum = Checksum(ip.RawBytes())

	ipBody := ip.RawBytes()

	eth := &EthernetHeader{
		DstMAC: dstMAC,
		SrcMAC: srcMAC,
		Type:   EtherTypeIPv4,
	}

	frame := append(BuildEthernetHeader(eth), append(ipBody, ospfBody...)...)

	// Verify IP protocol is 89 (OSPF)
	if ipBody[9] != 89 {
		t.Errorf("IP protocol = %d, want 89 (OSPF)", ipBody[9])
	}

	// Verify OSPF version is 2
	ospfStart := 14 + 20
	if frame[ospfStart] != 2 {
		t.Errorf("OSPF version = %d, want 2", frame[ospfStart])
	}

	// Verify OSPF type is Hello
	if frame[ospfStart+1] != OSPFTypeHello {
		t.Errorf("OSPF type = %d, want %d", frame[ospfStart+1], OSPFTypeHello)
	}
}
