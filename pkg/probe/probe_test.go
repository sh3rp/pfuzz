package probe

import (
	"net"
	"testing"

	"pfuzz/pkg/packet"
)

func TestMatcherIsEmpty(t *testing.T) {
	var m Matcher
	m.ICMPType = 255
	m.ICMPCode = 255
	if !m.IsEmpty() {
		t.Error("empty matcher should report IsEmpty() == true")
	}

	m.SrcIP = net.IPv4(1, 2, 3, 4)
	if m.IsEmpty() {
		t.Error("matcher with SrcIP should not be empty")
	}
}

func TestMatcherMatchesTCP(t *testing.T) {
	m := Matcher{
		Proto:     packet.IPProtoTCP,
		SrcPort:   80,
		TCPFlags:  packet.TCPFlagSYN | packet.TCPFlagACK,
		DstIP:     net.IPv4(10, 0, 0, 1),
		ICMPType:  255,
		ICMPCode:  255,
	}

	// Should match.
	resp := &Response{
		Raw:      make([]byte, 54), // 14 eth + 20 ip + 20 tcp
		SrcIP:    net.IPv4(192, 168, 1, 1),
		DstIP:    net.IPv4(10, 0, 0, 1),
		Proto:    packet.IPProtoTCP,
		SrcPort:  80,
		DstPort:  12345,
		TCPFlags: packet.TCPFlagSYN | packet.TCPFlagACK,
	}
	p := &Probe{Matcher: m}
	if !p.matches(resp) {
		t.Error("expected match for SYN-ACK from port 80")
	}

	// Should NOT match: wrong port.
	resp.SrcPort = 443
	if p.matches(resp) {
		t.Error("should not match wrong port")
	}

	// Should NOT match: missing SYN flag.
	resp.SrcPort = 80
	resp.TCPFlags = packet.TCPFlagACK
	if p.matches(resp) {
		t.Error("should not match when required flag is missing")
	}
}

func TestMatcherTCPFlagsNot(t *testing.T) {
	m := Matcher{
		Proto:       packet.IPProtoTCP,
		TCPFlagsNot: packet.TCPFlagRST,
		ICMPType:    255,
		ICMPCode:    255,
	}

	// Should match: no RST.
	resp := &Response{
		Raw:      make([]byte, 54),
		Proto:    packet.IPProtoTCP,
		TCPFlags: packet.TCPFlagSYN | packet.TCPFlagACK,
	}
	p := &Probe{Matcher: m}
	if !p.matches(resp) {
		t.Error("expected match (no RST flag)")
	}

	// Should NOT match: RST is set.
	resp.TCPFlags = packet.TCPFlagRST
	if p.matches(resp) {
		t.Error("should not match when RST flag is set")
	}
}

func TestMatcherMatchesICMP(t *testing.T) {
	m := Matcher{
		Proto:    packet.IPProtoICMP,
		ICMPType: 0, // echo reply
		ICMPCode: 0,
	}

	resp := &Response{
		Raw:      make([]byte, 42),
		Proto:    packet.IPProtoICMP,
		ICMPType: 0,
		ICMPCode: 0,
	}
	p := &Probe{Matcher: m}
	if !p.matches(resp) {
		t.Error("expected match for ICMP echo reply")
	}

	// Should NOT match: wrong type.
	resp.ICMPType = 11 // time exceeded
	if p.matches(resp) {
		t.Error("should not match wrong ICMP type")
	}
}

func TestMatcherMatchesSrcIP(t *testing.T) {
	m := Matcher{
		SrcIP:    net.IPv4(192, 168, 1, 100),
		ICMPType: 255,
		ICMPCode: 255,
	}

	resp := &Response{
		Raw:   make([]byte, 42),
		SrcIP: net.IPv4(192, 168, 1, 100),
	}
	p := &Probe{Matcher: m}
	if !p.matches(resp) {
		t.Error("expected match for source IP")
	}

	resp.SrcIP = net.IPv4(10, 0, 0, 1)
	if p.matches(resp) {
		t.Error("should not match different source IP")
	}
}

func TestMatcherNoRestrictions(t *testing.T) {
	// Empty matcher (with sentinel ICMP values) should match everything.
	m := Matcher{
		ICMPType: 255,
		ICMPCode: 255,
	}

	for _, proto := range []uint8{packet.IPProtoTCP, packet.IPProtoUDP, packet.IPProtoICMP} {
		resp := &Response{
			Raw:   make([]byte, 42),
			Proto: proto,
		}
		p := &Probe{Matcher: m}
		if !p.matches(resp) {
			t.Errorf("empty matcher should match proto %d", proto)
		}
	}
}

func TestMatcherMinPayloadLen(t *testing.T) {
	m := Matcher{
		MinPayloadLen: 10,
		ICMPType:      255,
		ICMPCode:      255,
	}

	// TCP response: 14 (eth) + 20 (ip) + 20 (tcp) + 10 (payload) = 64
	// Need valid IP header so getHeaderLen computes correct IHL.
	frame64 := make([]byte, 64)
	frame64[14] = 0x45 // version 4, IHL 5 (= 20 bytes)
	resp := &Response{
		Raw:     frame64,
		Proto:   packet.IPProtoTCP,
		SrcPort: 80,
	}
	p := &Probe{Matcher: m}
	if !p.matches(resp) {
		t.Error("expected match: payload >= 10")
	}

	// Too short: 14 + 20 + 20 + 5 = 59
	frame59 := make([]byte, 59)
	frame59[14] = 0x45
	resp.Raw = frame59
	if p.matches(resp) {
		t.Error("should not match: payload < 10")
	}
}

func TestParseResponseTCP(t *testing.T) {
	// Build a minimal Ethernet + IP + TCP frame.
	frame := make([]byte, 54)
	// Ethernet header (14 bytes) - zeros are fine
	// IP header (20 bytes at offset 14)
	frame[14] = 0x45             // version 4, IHL 5
	frame[15] = 0                // TOS
	frame[16] = 0               // total length high
	frame[17] = 34              // total length low (20 ip + 14 tcp... actually 20+20=40)
	frame[18] = 0               // identification
	frame[19] = 0
	frame[20] = 0x40            // flags + fragment (DF)
	frame[21] = 0
	frame[22] = 64              // TTL
	frame[23] = 6               // protocol TCP
	frame[24] = 0               // checksum
	frame[25] = 0
	copy(frame[26:30], []byte{10, 0, 0, 1})   // src IP
	copy(frame[30:34], []byte{192, 168, 1, 1}) // dst IP

	// TCP header (20 bytes at offset 34)
	frame[34] = 0                   // src port high
	frame[35] = 80                  // src port low (80)
	frame[36] = 0                   // dst port high
	frame[37] = 12345 & 0xFF        // dst port low
	frame[38] = 0                   // seq num
	frame[39] = 0
	frame[40] = 0
	frame[41] = 0
	frame[42] = 0                   // ack num
	frame[43] = 0
	frame[44] = 0
	frame[45] = 0
	frame[46] = 5 << 4              // data offset 5
	frame[47] = 0x02                // SYN flag
	frame[48] = 0                   // window
	frame[49] = 0
	frame[50] = 0                   // checksum
	frame[51] = 0
	frame[52] = 0                   // urgent pointer
	frame[53] = 0

	resp, err := parseResponse(frame)
	if err != nil {
		t.Fatalf("parseResponse error: %v", err)
	}

	if resp.Proto != 6 {
		t.Errorf("expected proto 6 (TCP), got %d", resp.Proto)
	}
	if resp.SrcPort != 80 {
		t.Errorf("expected src port 80, got %d", resp.SrcPort)
	}
	if resp.TCPFlags != packet.TCPFlagSYN {
		t.Errorf("expected SYN flag, got 0x%04x", resp.TCPFlags)
	}
}

func TestParseResponseICMP(t *testing.T) {
	frame := make([]byte, 42)
	// IP header
	frame[14] = 0x45
	frame[17] = 22 // total length (20 ip + 2 icmp)
	frame[20] = 0x40
	frame[22] = 64
	frame[23] = 1 // ICMP
	copy(frame[26:30], []byte{10, 0, 0, 1})
	copy(frame[30:34], []byte{192, 168, 1, 1})

	// ICMP header
	frame[34] = 0   // type (echo reply)
	frame[35] = 0   // code
	frame[36] = 0   // checksum
	frame[37] = 0

	resp, err := parseResponse(frame)
	if err != nil {
		t.Fatalf("parseResponse error: %v", err)
	}

	if resp.Proto != 1 {
		t.Errorf("expected proto 1 (ICMP), got %d", resp.Proto)
	}
	if resp.ICMPType != 0 {
		t.Errorf("expected ICMP type 0, got %d", resp.ICMPType)
	}
	if resp.ICMPCode != 0 {
		t.Errorf("expected ICMP code 0, got %d", resp.ICMPCode)
	}
}

func TestParseResponseTooShort(t *testing.T) {
	frame := make([]byte, 20)
	_, err := parseResponse(frame)
	if err == nil {
		t.Error("expected error for short frame")
	}
}
