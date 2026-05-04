package replay

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"pfuzz/internal/packet"
	"pfuzz/internal/socket"
)

// Session holds the resolved interface and replays a Config's packets.
type Session struct {
	Iface *net.Interface
	Cfg   *Config
}

// NewSession resolves the network interface and returns a ready Session.
func NewSession(cfg *Config) (*Session, error) {
	var iface *net.Interface
	var err error

	if cfg.Interface != "" {
		iface, err = net.InterfaceByName(cfg.Interface)
	} else {
		iface, err = detectInterface()
	}
	if err != nil {
		return nil, fmt.Errorf("resolve interface: %w", err)
	}

	return &Session{Iface: iface, Cfg: cfg}, nil
}

// Run replays the configured packets in sequence, pausing between each.
func (s *Session) Run() error {
	srcMAC := []byte(s.Iface.HardwareAddr)

	// Pre-compute total sends (including repeats) for the counter.
	total := 0
	for _, pkt := range s.Cfg.Packets {
		repeat := 1
		if pkt.Repeat != nil {
			r, err := pkt.Repeat.Int()
			if err != nil {
				return fmt.Errorf("resolve repeat: %w", err)
			}
			if r < 0 {
				repeat = 0 // 0 = infinite, don't count toward total
			} else if r > 0 {
				repeat = r
			}
		}
		if repeat == 0 {
			// infinite — skip counting but mark that we have infinities
		} else {
			total += repeat
		}
	}

	count := 0
	for i, pkt := range s.Cfg.Packets {
		repeat := 1
		if pkt.Repeat != nil {
			r, err := pkt.Repeat.Int()
			if err != nil {
				return fmt.Errorf("resolve repeat: %w", err)
			}
			if r < 0 {
				repeat = 0 // 0 = infinite
			} else if r > 0 {
				repeat = r
			}
		}

		for rep := 0; repeat == 0 || rep < repeat; rep++ {
			count++

			frame, err := s.buildFrame(srcMAC, &pkt)
			if err != nil {
				return fmt.Errorf("packet %d (%s): %w", i, pkt.Type, err)
			}

			if repeat == 0 {
				fmt.Printf("[%d] %s — %d bytes (repeat ∞)\n", count, pkt.Type, len(frame))
			} else if repeat > 1 {
				fmt.Printf("[%d/%d] %s — %d bytes (repeat %d/%d)\n", count, total, pkt.Type, len(frame), rep+1, repeat)
			} else {
				fmt.Printf("[%d/%d] %s — %d bytes\n", count, total, pkt.Type, len(frame))
			}
			hexDumpBytes(frame)

			if !s.Cfg.DryRun {
				if err := s.sendFrame(&pkt, srcMAC, frame); err != nil {
					return fmt.Errorf("send packet %d: %w", i, err)
				}
			}

			// Pause after sending (between this send and the next).
			// Skip sleep in dry-run mode for fast iteration.
			if !s.Cfg.DryRun {
				if d := pkt.DurationOrDefault(s.Cfg.Pause); d > 0 {
					time.Sleep(d)
				}
			}
		}
	}

	return nil
}

// sendTransmit sends a single built frame using the correct socket type.
func (s *Session) sendFrame(pkt *Packet, srcMAC []byte, frame []byte) error {
	switch pkt.Type {
	case "arp", "ethernet":
		return socket.SendEthernet(s.Iface, frame)
	default:
		dstIP := net.ParseIP(pkt.DstIP)
		if dstIP == nil || dstIP.To4() == nil {
			// For ARP, SendARP already handled; for others try ip_dst.
			return fmt.Errorf("missing ip_dst for non-ARP send")
		}
		return socket.SendIPv4(s.Iface, frame, dstIP)
	}
}

// ── Packet builders (mirror main.go, driven by Packet config) ─────

func (s *Session) buildFrame(srcMAC []byte, pkt *Packet) ([]byte, error) {
	ethType, err := parseEtherType(pkt.Ether, pkt.Type)
	if err != nil {
		return nil, err
	}

	switch pkt.Type {
	case "tcp":
		return s.buildTCP(srcMAC, ethType, pkt)
	case "udp":
		return s.buildUDP(srcMAC, ethType, pkt)
	case "icmp":
		return s.buildICMP(srcMAC, ethType, pkt)
	case "ospf":
		return s.buildOSPF(srcMAC, ethType, pkt)
	case "arp":
		return s.buildARP(srcMAC, ethType, pkt)
	case "ethernet":
		return s.buildEthOnly(srcMAC, ethType, pkt)
	default:
		return nil, fmt.Errorf("unknown packet type: %s", pkt.Type)
	}
}

// ── helpers ────────────────────────────────────────────────────────

func (s *Session) defaultMACs(pkt *Packet) (net.HardwareAddr, net.HardwareAddr) {
	src := net.HardwareAddr(s.Iface.HardwareAddr)
	if pkt.SrcMAC != "" {
		if m, err := parseMAC(pkt.SrcMAC, "src_mac"); err == nil {
			src = m
		}
	}

	dstMAC := pkt.DstMAC
	if dstMAC != "" {
		m, err := parseMAC(dstMAC, "dst_mac")
		if err == nil {
			return src, m
		}
	}
	// If no dst specified and no global --eth-dst, broadcast for ARP,
	// zero-fill for others (same as main.go).
	return src, net.HardwareAddr{0, 0, 0, 0, 0, 0}
}

func (s *Session) resolveIPs(pkt *Packet) (net.IP, net.IP) {
	src := net.ParseIP(pkt.SrcIP).To4()
	dst := net.ParseIP(pkt.DstIP).To4()
	return src, dst
}

func (s *Session) defaultSrc(pkt *Packet, hint string) string {
	if pkt.SrcIP != "" {
		return pkt.SrcIP
	}
	// For ARP, use arp_src.
	if pkt.ARPSrcIP != "" {
		return pkt.ARPSrcIP
	}
	return ""
}

func ipOrDie(ip net.IP, field string) net.IP {
	if ip == nil {
		panic(fmt.Sprintf("nil IP for %s", field))
	}
	return ip
}

func intPtr(i int) *int          { return &i }
func uint32Ptr(u uint32) *uint32 { return &u }

func (s *Session) buildTCP(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	srcIP, dstIP := s.resolveIPs(pkt)
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("TCP needs ip_src and ip_dst")
	}

	var srcPort uint16
	if pkt.SrcPort != nil {
		var err error
		srcPort, err = uint16FromInt(pkt.SrcPort.MustInt(), "tcp_sport")
		if err != nil {
			return nil, err
		}
	} else {
		srcPort = randomUint16()
	}

	var dstPort uint16
	if pkt.DstPort != nil {
		var err error
		dstPort, err = uint16FromInt(pkt.DstPort.MustInt(), "tcp_dport")
		if err != nil {
			return nil, err
		}
	}

	seq := uint32(0)
	if pkt.Seq != nil {
		seq = pkt.Seq.MustUint32()
	} else {
		seq = randomUint32()
	}

	ack := uint32(0)
	if pkt.Ack != nil {
		ack = pkt.Ack.MustUint32()
	}

	flags := parseTCPFlags(pkt.Flags)
	window := 65535
	if pkt.Window != nil {
		window = pkt.Window.MustInt()
	}
	window16, err := uint16FromInt(window, "tcp_window")
	if err != nil {
		return nil, err
	}

	tcp := &packet.TCPHeader{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: 5,
		Flags:      flags,
		Window:     window16,
	}

	var payload []byte
	if pkt.TCPPayload != "" {
		var err error
		payload, err = hexToBytes(pkt.TCPPayload)
		if err != nil {
			return nil, fmt.Errorf("tcp_payload: %v", err)
		}
	}

	tcp.HeaderChecksum = packet.TCPChecksum(srcIP, dstIP, tcp, payload)
	tcpBody := append(tcp.RawBytes(), payload...)

	hdr := packet.NewIPHeader(srcIP, dstIP, 6, len(tcpBody))
	if err := s.fillIPHeader(hdr, pkt); err != nil {
		return nil, err
	}
	hdr.HeaderChecksum = packet.Checksum(hdr.RawBytes())

	return append(hdr.RawBytes(), tcpBody...), nil
}

func (s *Session) buildUDP(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	srcIP, dstIP := s.resolveIPs(pkt)
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("UDP needs ip_src and ip_dst")
	}

	var srcPort uint16
	if pkt.UDPSrcPort != nil {
		var err error
		srcPort, err = uint16FromInt(pkt.UDPSrcPort.MustInt(), "udp_sport")
		if err != nil {
			return nil, err
		}
	} else {
		srcPort = randomUint16()
	}

	var dstPort uint16
	if pkt.UDPDstPort != nil {
		var err error
		dstPort, err = uint16FromInt(pkt.UDPDstPort.MustInt(), "udp_dport")
		if err != nil {
			return nil, err
		}
	}

	var payload []byte
	if pkt.UDPPayload != "" {
		var err error
		payload, err = hexToBytes(pkt.UDPPayload)
		if err != nil {
			return nil, fmt.Errorf("udp_payload: %v", err)
		}
	}

	udp := packet.NewUDPHeader(srcPort, dstPort, len(payload))
	udp.HeaderChecksum = packet.UDPChecksum(srcIP, dstIP, udp, payload)
	udpBody := append(udp.RawBytes(), payload...)

	hdr := packet.NewIPHeader(srcIP, dstIP, 17, len(udpBody))
	if err := s.fillIPHeader(hdr, pkt); err != nil {
		return nil, err
	}
	hdr.HeaderChecksum = packet.Checksum(hdr.RawBytes())

	return append(hdr.RawBytes(), udpBody...), nil
}

func (s *Session) buildICMP(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	srcIP, dstIP := s.resolveIPs(pkt)
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("ICMP needs ip_src and ip_dst")
	}

	var payload []byte
	if pkt.ICMPPayload != "" {
		var err error
		payload, err = hexToBytes(pkt.ICMPPayload)
		if err != nil {
			return nil, fmt.Errorf("icmp_payload: %v", err)
		}
	}

	icmpType := uint8(8) // echo request default
	if pkt.ICMPType != nil {
		v, err := uint8FromInt(pkt.ICMPType.MustInt(), "icmp_type")
		if err != nil {
			return nil, err
		}
		icmpType = v
	}
	icmpCode := uint8(0)
	if pkt.ICMPCode != nil {
		v, err := uint8FromInt(pkt.ICMPCode.MustInt(), "icmp_code")
		if err != nil {
			return nil, err
		}
		icmpCode = v
	}

	id := uint16(0)
	if pkt.ICMPID != nil {
		v, err := uint16FromInt(pkt.ICMPID.MustInt(), "icmp_id")
		if err != nil {
			return nil, err
		}
		id = v
	} else {
		id = randomUint16()
	}

	seq := uint16(0)
	if pkt.ICMPSeq != nil {
		v, err := uint16FromInt(pkt.ICMPSeq.MustInt(), "icmp_seq")
		if err != nil {
			return nil, err
		}
		seq = v
	}

	hdr := &packet.ICMPHeader{
		Type:       icmpType,
		Code:       icmpCode,
		Identifier: id,
		SeqNum:     seq,
	}

	raw := hdr.RawBytes()
	raw[2] = 0
	raw[3] = 0
	full := append(raw, payload...)
	hdr.Checksum = packet.Checksum(full)

	body := append(hdr.RawBytes(), payload...)

	ipHdr := packet.NewIPHeader(srcIP, dstIP, 1, len(body))
	if err := s.fillIPHeader(ipHdr, pkt); err != nil {
		return nil, err
	}
	ipHdr.HeaderChecksum = packet.Checksum(ipHdr.RawBytes())

	return append(ipHdr.RawBytes(), body...), nil
}

func (s *Session) buildOSPF(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	srcIP, dstIP := s.resolveIPs(pkt)
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("OSPF needs ip_src and ip_dst")
	}

	var rid net.IP
	if pkt.OSPFRid != "" {
		rid = net.ParseIP(pkt.OSPFRid).To4()
		if rid == nil {
			return nil, fmt.Errorf("ospf_rid must be an IPv4 address")
		}
	}
	if rid == nil || rid.Equal(net.IPv4zero) {
		rid = srcIP
	}

	aidStr := pkt.OSPFAid
	if aidStr == "" {
		aidStr = "0.0.0.0"
	}
	netStr := pkt.OSPFNet
	if netStr == "" {
		netStr = "0.0.0.0"
	}
	aid := net.ParseIP(aidStr).To4()
	netMask := net.ParseIP(netStr).To4()
	if aid == nil || netMask == nil {
		return nil, fmt.Errorf("invalid ospf_aid or ospf_net")
	}

	var ospfType uint8
	switch pkt.OSPFType {
	case "hello":
		ospfType = packet.OSPFTypeHello
	case "dbd":
		ospfType = packet.OSPFTypeDBD
	case "lsr":
		ospfType = packet.OSPFTypeLSR
	case "lsu":
		ospfType = packet.OSPFTypeLSU
	case "lsa":
		ospfType = packet.OSPFTypeLSAck
	case "":
		ospfType = packet.OSPFTypeHello
	default:
		return nil, fmt.Errorf("unknown ospf_type: %s", pkt.OSPFType)
	}

	var body []byte
	switch pkt.OSPFType {
	case "hello", "":
		var helloNbrs []net.IP
		if pkt.OSPFNbr != "" {
			for _, n := range strings.Split(pkt.OSPFNbr, ",") {
				n = strings.TrimSpace(n)
				if nIP := net.ParseIP(n).To4(); nIP != nil {
					helloNbrs = append(helloNbrs, nIP)
				} else {
					return nil, fmt.Errorf("invalid ospf_neighbors entry: %s", n)
				}
			}
		}
		helloInt := 10
		if pkt.OSPFHi != nil {
			helloInt = pkt.OSPFHi.MustInt()
		}
		helloInt16, err := uint16FromInt(helloInt, "ospf_hello_int")
		if err != nil {
			return nil, err
		}
		dp := 1
		if pkt.OSPFDp != nil {
			dp = pkt.OSPFDp.MustInt()
		}
		dp8, err := uint8FromInt(dp, "ospf_dr_pri")
		if err != nil {
			return nil, err
		}
		di := 40
		if pkt.OSPFDi != nil {
			di = pkt.OSPFDi.MustInt()
		}
		if di < 0 {
			return nil, fmt.Errorf("ospf_dead_int must be non-negative")
		}
		dr := net.ParseIP(pkt.OSPFDR).To4()
		if pkt.OSPFDR != "" && dr == nil {
			return nil, fmt.Errorf("invalid ospf_dr: %s", pkt.OSPFDR)
		}
		fdr := net.ParseIP(pkt.OSPFFDR).To4()
		if pkt.OSPFFDR != "" && fdr == nil {
			return nil, fmt.Errorf("invalid ospf_fdr: %s", pkt.OSPFFDR)
		}
		helloBody := &packet.OSPFHelloBody{
			NetworkMask:   netMask,
			HelloInterval: helloInt16,
			Options:       0,
			RouterPri:     dp8,
			RouterDeadInt: uint32(di),
			DR:            dr,
			FDR:           fdr,
			Neighbors:     helloNbrs,
		}
		body = packet.BuildHello(helloBody)

	case "dbd":
		body = make([]byte, 8)
		binary.BigEndian.PutUint16(body[0:2], 1500)

	case "lsr":
		body = make([]byte, 12)
		binary.BigEndian.PutUint32(body[0:4], 1)
		binary.BigEndian.PutUint32(body[4:8], 0)
		binary.BigEndian.PutUint32(body[8:12], binary.BigEndian.Uint32(rid))

	case "lsu":
		if pkt.OSPFLSA != "" {
			lsaData, err := hexToBytes(pkt.OSPFLSA)
			if err != nil {
				return nil, fmt.Errorf("ospf_lsa: %v", err)
			}
			body = make([]byte, 4, 4+len(lsaData))
			binary.BigEndian.PutUint32(body[0:4], uint32(len(lsaData)/20))
			body = append(body, lsaData...)
		} else {
			body = make([]byte, 4)
		}

	case "lsa":
		if pkt.OSPFLSA != "" {
			lsaData, err := hexToBytes(pkt.OSPFLSA)
			if err != nil {
				return nil, fmt.Errorf("ospf_lsa: %v", err)
			}
			body = lsaData
		} else {
			body = make([]byte, 20)
		}
	}

	ospfHdr := packet.NewOSPFHeader(ospfType, rid, aid, len(body))
	ospfRaw := ospfHdr.RawBytes()
	full := append(ospfRaw, body...)
	ospfHdr.Checksum = packet.Checksum(full)
	finalHeader := ospfHdr.RawBytes()
	ospfBody := append(finalHeader, body...)

	ipHdr := packet.NewIPHeader(srcIP, dstIP, 89, len(ospfBody))
	if err := s.fillIPHeader(ipHdr, pkt); err != nil {
		return nil, err
	}
	ipHdr.HeaderChecksum = packet.Checksum(ipHdr.RawBytes())

	return append(ipHdr.RawBytes(), ospfBody...), nil
}

func (s *Session) buildARP(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	src := net.HardwareAddr(s.Iface.HardwareAddr)
	if pkt.SrcMAC != "" {
		m, err := parseMAC(pkt.SrcMAC, "src_mac")
		if err != nil {
			return nil, err
		}
		src = m
	}

	// src_mac from config overrides interface MAC.
	if pkt.ARPSrcMAC != "" {
		m, err := parseMAC(pkt.ARPSrcMAC, "arp_src_mac")
		if err != nil {
			return nil, err
		}
		src = m
	}

	// dst MAC: use explicit, or 00:00:00:00:00:00 for requests.
	dstMAC := net.HardwareAddr{0, 0, 0, 0, 0, 0}
	if pkt.ARPDstMAC != "" {
		m, err := parseMAC(pkt.ARPDstMAC, "arp_dst_mac")
		if err != nil {
			return nil, err
		}
		dstMAC = m
	} else if pkt.DstMAC != "" {
		m, err := parseMAC(pkt.DstMAC, "dst_mac")
		if err != nil {
			return nil, err
		}
		dstMAC = m
	} else if pkt.ARPOp != "reply" {
		dstMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}

	srcIP := net.ParseIP(pkt.ARPSrcIP).To4()
	dstIP := net.ParseIP(pkt.ARPDstIP).To4()
	if srcIP == nil || dstIP == nil {
		return nil, fmt.Errorf("ARP needs arp_src and arp_dst")
	}

	op := packet.ARPOpRequest
	switch pkt.ARPOp {
	case "", "request":
	case "reply":
		op = packet.ARPOpReply
	default:
		return nil, fmt.Errorf("arp_op must be request or reply")
	}

	arp := &packet.ARPHeader{
		HardwareType: 1,
		ProtocolType: 0x0800,
		HardwareLen:  6,
		ProtocolLen:  4,
		Operation:    op,
		SenderMAC:    src,
		SenderIP:     srcIP,
		TargetMAC:    dstMAC,
		TargetIP:     dstIP,
	}

	return append(packet.BuildEthernetHeader(&packet.EthernetHeader{
		DstMAC: dstMAC, SrcMAC: src, Type: ethType,
	}), packet.BuildARP(arp)...), nil
}

func (s *Session) buildEthOnly(srcMAC []byte, ethType uint16, pkt *Packet) ([]byte, error) {
	src := net.HardwareAddr(srcMAC)
	if pkt.SrcMAC != "" {
		m, err := parseMAC(pkt.SrcMAC, "src_mac")
		if err != nil {
			return nil, err
		}
		src = m
	}
	dstMAC := net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	if pkt.DstMAC != "" {
		m, err := parseMAC(pkt.DstMAC, "dst_mac")
		if err != nil {
			return nil, err
		}
		dstMAC = m
	}

	return packet.BuildEthernetHeader(&packet.EthernetHeader{
		DstMAC: dstMAC, SrcMAC: src, Type: ethType,
	}), nil
}

// fillIPHeader sets TTL, ID, DSCP, and DF on an IP header from the packet config.
func (s *Session) fillIPHeader(hdr *packet.IPHeader, pkt *Packet) error {
	if pkt.TTL != nil {
		ttl, err := uint8FromInt(pkt.TTL.MustInt(), "ip_ttl")
		if err != nil {
			return err
		}
		hdr.TTL = ttl
	} else {
		hdr.TTL = 64
	}

	if pkt.ID != nil {
		id, err := uint16FromInt(pkt.ID.MustInt(), "ip_id")
		if err != nil {
			return err
		}
		hdr.Identification = id
	} else {
		hdr.Identification = randomUint16()
	}

	if pkt.DSCP != nil {
		if pkt.DSCP.MustInt() < 0 || pkt.DSCP.MustInt() > 63 {
			return fmt.Errorf("ip_dscp must be in range 0-63")
		}
		hdr.TOS = uint8(pkt.DSCP.MustInt()) << 2
	}

	if pkt.DF != nil {
		df, err := pkt.DF.Bool()
		if err != nil {
			return err
		}
		if !df {
			hdr.FlagsFragment &= 0xBFFF
		}
	}
	return nil
}

// ── low-level helpers ──────────────────────────────────────────────

func parseMAC(s, field string) (net.HardwareAddr, error) {
	m, err := net.ParseMAC(s)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", field, err)
	}
	if len(m) != 6 {
		return nil, fmt.Errorf("invalid %s: expected 6-byte MAC", field)
	}
	return m, nil
}

func uint16FromInt(v int, field string) (uint16, error) {
	if v < 0 || v > 0xffff {
		return 0, fmt.Errorf("%s must be in range 0-65535", field)
	}
	return uint16(v), nil
}

func uint8FromInt(v int, field string) (uint8, error) {
	if v < 0 || v > 0xff {
		return 0, fmt.Errorf("%s must be in range 0-255", field)
	}
	return uint8(v), nil
}

func parseEtherType(s string, defaultType string) (uint16, error) {
	if s == "" {
		switch defaultType {
		case "arp":
			return packet.EtherTypeARP, nil
		case "ethernet":
			return 0x0000, nil
		default:
			return 0x0800, nil
		}
	}
	v, err := strconv.ParseUint(s, 0, 16)
	if err != nil {
		return 0, err
	}
	return uint16(v), nil
}

func parseTCPFlags(s string) uint16 {
	var flags uint16
	for _, f := range splitFlags(s) {
		switch f {
		case "fin":
			flags |= packet.TCPFlagFIN
		case "syn":
			flags |= packet.TCPFlagSYN
		case "rst":
			flags |= packet.TCPFlagRST
		case "psh":
			flags |= packet.TCPFlagPSH
		case "ack":
			flags |= packet.TCPFlagACK
		case "urg":
			flags |= packet.TCPFlagURG
		case "ece":
			flags |= packet.TCPFlagECE
		case "cwr":
			flags |= packet.TCPFlagCWR
		}
	}
	return flags
}

func splitFlags(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == '-' || c == '_' || c == ',' || c == ' ' || c == '\t' {
			if cur != "" {
				out = append(out, strings.ToLower(cur))
			}
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, strings.ToLower(cur))
	}
	return out
}

func hexToBytes(s string) ([]byte, error) {
	c := ""
	for _, r := range s {
		if r != ' ' && r != ':' {
			c += string(r)
		}
	}
	if len(c)%2 != 0 {
		return nil, fmt.Errorf("odd-length hex")
	}
	b := make([]byte, len(c)/2)
	for i := 0; i < len(c); i += 2 {
		var n byte
		for j := 0; j < 2; j++ {
			ch := c[i+j]
			switch {
			case ch >= '0' && ch <= '9':
				n = n*16 + (ch - '0')
			case ch >= 'a' && ch <= 'f':
				n = n*16 + (ch - 'a' + 10)
			case ch >= 'A' && ch <= 'F':
				n = n*16 + (ch - 'A' + 10)
			default:
				return nil, fmt.Errorf("invalid hex: %c", ch)
			}
		}
		b[i/2] = n
	}
	return b, nil
}

func randomUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return uint16(b[0])<<8 | uint16(b[1])
}

func randomUint32() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func detectInterface() (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			if _, err := iface.Addrs(); err == nil {
				return &iface, nil
			}
		}
	}
	return nil, fmt.Errorf("no suitable interface found")
}

func hexDumpBytes(data []byte) {
	fmt.Print("  ")
	for i := 0; i < len(data); i += 16 {
		rem := len(data) - i
		fmt.Printf("%04x  ", i)
		for j := 0; j < 16 && j < rem; j++ {
			if j == 8 {
				fmt.Print(" ")
			}
			fmt.Printf("%02x ", data[i+j])
		}
		for j := rem; j < 16; j++ {
			if j == 8 {
				fmt.Print("  ")
			}
			fmt.Print("   ")
		}
		fmt.Print(" |")
		for j := 0; j < 16 && j < rem; j++ {
			c := data[i+j]
			if c >= 0x20 && c < 0x7e {
				fmt.Printf("%c", c)
			} else {
				fmt.Print(".")
			}
		}
		fmt.Print("|\n  ")
	}
}
