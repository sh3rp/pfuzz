// pfuzz — raw packet fuzzer and craft tool.
//
// Builds and transmits low-level network frames (Ethernet, ARP, ICMP,
// OSPF, TCP, UDP) over a user-specified interface.  Every field is
// configurable via flags; sensible defaults and auto-detection are
// provided for the rest.
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"pfuzz/pkg/packet"
	"pfuzz/pkg/probe"
	"pfuzz/pkg/replay"
	"pfuzz/pkg/socket"
)

// ── CLI flags ──────────────────────────────────────────────────────
// Flags are grouped by protocol so the help output is easy to scan.

// Generic / top-level flags.
var (
	replayFile = flag.String("replay", "", "JSON replay config file (overrides all other flags)")
	dryRun     = flag.Bool("dry-run", false, "Dry run: print packets but never send (only valid with --replay)")
	vars       = flag.String("vars", "", "Comma-separated key=value pairs to override/merge with config vars (e.g. TARGET=10.0.0.1,PORT=8080)")
	pktType    = flag.String("type", "tcp", "Packet type: tcp, udp, icmp, ospf, arp, ethernet")
	count      = flag.Int("count", 1, "Number of packets to send (0 = infinite)")
	delay      = flag.Duration("delay", 0, "Delay between successive sends")
	ifaceName  = flag.String("iface", "", "Network interface to use (auto-detected if omitted)")
	hexDump    = flag.Bool("dump", false, "Hex-dump the built packet and exit without sending")
	outputHex  = flag.Bool("hex", false, "Print raw hex dump before sending (keeps going)")
)

// Probe flags — send a packet and wait for a response.
var (
	probeMode    = flag.Bool("probe", false, "Probe mode: send packet(s) and wait for matching response(s)")
	probeTimeout = flag.Duration("timeout", 5*time.Second, "How long to wait for each probe response (default 5s)")
	matchStr     = flag.String("match", "", "Response filter: comma-separated key=value pairs (src-ip, dst-ip, proto, src-port, dst-port, tcp-flags, tcp-flags-not, icmp-type, icmp-code, min-payload)")
)

// Ethernet-level flags.
var (
	ethDst     = flag.String("eth-dst", "", "Destination MAC (e.g. ff:ff:ff:ff:ff:ff)")
	ethSrc     = flag.String("eth-src", "", "Source MAC (auto-detected if omitted)")
	ethTypeStr = flag.String("eth-type", "0x0800", "EtherType (e.g. 0x0800, 0x0806, 0x86DD)")
)

// ARP flags.
var (
	arpOp     = flag.String("arp-op", "request", "ARP operation: request or reply")
	arpSrcIP  = flag.String("arp-src", "", "ARP sender IP")
	arpDstIP  = flag.String("arp-dst", "", "ARP target IP")
	arpSrcMAC = flag.String("arp-src-mac", "", "ARP sender MAC (auto-detected if omitted)")
	arpDstMAC = flag.String("arp-dst-mac", "00:00:00:00:00:00", "ARP target MAC")
)

// IP-level flags (shared across TCP, UDP, ICMP, OSPF).
var (
	ipSrc   = flag.String("ip-src", "", "Source IP address")
	ipDst   = flag.String("ip-dst", "", "Destination IP address")
	ipProto = flag.String("ip-proto", "tcp", "IP protocol: tcp, udp, icmp, ospf")
	ipTTL   = flag.Int("ip-ttl", 64, "IP time-to-live")
	ipID    = flag.Int("ip-id", 0, "IP identification (0 = random)")
	ipDSCP  = flag.Int("ip-dscp", 0, "IP DSCP value (0-63)")
	ipDF    = flag.Bool("ip-df", true, "Set Don't Fragment flag")
)

// TCP-specific flags.
var (
	tcpSport   = flag.Int("tcp-sport", 0, "Source port (0 = random)")
	tcpDport   = flag.Int("tcp-dport", 80, "Destination port")
	tcpSeq     = flag.Uint64("tcp-seq", 0, "Sequence number (0 = random)")
	tcpAck     = flag.Uint64("tcp-ack", 0, "Acknowledgment number (0 = none)")
	tcpFlags   = flag.String("tcp-flags", "syn", "TCP flags: syn, ack, fin, rst, psh, urg, or combos like syn-ack")
	tcpWindow  = flag.Int("tcp-window", 65535, "TCP window size")
	tcpPayload = flag.String("tcp-payload", "", "TCP payload as hex string (e.g. '48454c4c4f')")
)

// UDP-specific flags.
var (
	udpSport   = flag.Int("udp-sport", 0, "Source port (0 = random)")
	udpDport   = flag.Int("udp-dport", 53, "Destination port")
	udpPayload = flag.String("udp-payload", "", "UDP payload as hex string")
)

// ICMP-specific flags.
var (
	icmpTypeVal = flag.Int("icmp-type", 8, "ICMP type (default: 8 = echo request)")
	icmpCode    = flag.Int("icmp-code", 0, "ICMP code")
	icmpID      = flag.Int("icmp-id", 0, "ICMP identifier (0 = random)")
	icmpSeq     = flag.Int("icmp-seq", 0, "ICMP sequence number")
	icmpPayload = flag.String("icmp-payload", "", "ICMP payload as hex string")
)

// OSPF-specific flags.
var (
	ospfType = flag.String("ospf-type", "hello", "OSPF packet type: hello, dbd, lsr, lsu, lsa")
	ospfRid  = flag.String("ospf-rid", "", "OSPF Router ID (auto-detected from ip-src if omitted)")
	ospfAid  = flag.String("ospf-aid", "0.0.0.0", "OSPF Area ID (0.0.0.0 = backbone)")
	ospfNet  = flag.String("ospf-net", "0.0.0.0", "OSPF Network/Interface Mask")
	ospfHi   = flag.Int("ospf-hello-int", 10, "OSPF Hello Interval (seconds, hello type)")
	ospfDp   = flag.Int("ospf-dr-pri", 1, "OSPF Designated Router Priority (hello type)")
	ospfDi   = flag.Int("ospf-dead-int", 40, "OSPF Dead Interval (seconds, hello type)")
	ospfDR   = flag.String("ospf-dr", "0.0.0.0", "OSPF Designated Router IP (hello type)")
	ospfFDR  = flag.String("ospf-fdr", "0.0.0.0", "OSPF Foreign DR IP (hello type)")
	ospfNbr  = flag.String("ospf-neighbors", "", "OSPF neighbor Router IDs, comma-separated (hello type)")
	ospfLSA  = flag.String("ospf-lsa", "", "LSA entries as hex (type 1 per LSA: 20-byte header + body)")
)

// ── Main entry point ───────────────────────────────────────────────
//
// 1. Resolve the target network interface (explicit or auto-detected).
// 2. Fill in any missing MAC/IP defaults.
// 3. Parse the EtherType.
// 4. Loop: build a frame → optionally hex-dump → send → decrement count.
func main() {
	flag.Parse()

	// Replay mode: load JSON config and run the packet sequence.
	if *replayFile != "" {
		cfg, err := replay.Load(*replayFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		// CLI --dry-run overrides the JSON config.
		if *dryRun {
			cfg.DryRun = true
		}
		// Merge CLI --vars into config vars (CLI takes precedence).
		if *vars != "" {
			cliVars := parseVars(*vars)
			if cfg.Vars == nil {
				cfg.Vars = make(map[string]string)
			}
			for k, v := range cliVars {
				cfg.Vars[k] = v
			}
		}
		session, err := replay.NewSession(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if err := session.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "replay: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// Step 1 – pick the interface.
	iface, err := resolveInterface()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if *ifaceName != "" {
		iface, err = net.InterfaceByName(*ifaceName)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: interface %s: %v\n", *ifaceName, err)
			os.Exit(1)
		}
	}

	// Use the interface's own MAC as the default source.
	srcMAC := []byte(iface.HardwareAddr)

	// Step 2 – apply sane defaults for any flags the user left blank.
	if *ethSrc == "" {
		*ethSrc = net.HardwareAddr(srcMAC).String()
	}
	if *arpSrcMAC == "" {
		*arpSrcMAC = net.HardwareAddr(srcMAC).String()
	}
	if *ipSrc == "" {
		*ipSrc = ifaceIP(iface)
		if *ipSrc == "" {
			*ipSrc = "127.0.0.1"
		}
	}
	if *arpSrcIP == "" && (*pktType == "arp" || *pktType == "ethernet") {
		*arpSrcIP = *ipSrc
	}

	// Step 3 – parse the EtherType from the user's string.
	ethType, err := strconv.ParseUint(*ethTypeStr, 0, 16)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid ethertype: %s (%v)\n", *ethTypeStr, err)
		os.Exit(1)
	}

	// ── Probe mode: send packet(s) and wait for matching response(s) ──
	if *probeMode {
		var frame []byte
		switch *pktType {
		case "tcp":
			frame, err = buildTCPFrame(uint16(ethType))
		case "udp":
			frame, err = buildUDPFrame(uint16(ethType))
		case "icmp":
			frame, err = buildICMPFrame(uint16(ethType))
		case "ospf":
			frame, err = buildOSPFFrame(uint16(ethType))
		case "arp":
			frame, err = buildARPFrame(srcMAC, uint16(ethType))
		case "ethernet":
			frame, err = buildEthOnly(srcMAC, uint16(ethType))
		default:
			fmt.Fprintf(os.Stderr, "unknown type: %s\n", *pktType)
			os.Exit(1)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		if *hexDump || *outputHex {
			hexDumpBytes(frame)
		}

		matcher, err := parseMatch(*matchStr)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid --match: %v\n", err)
			os.Exit(1)
		}

		p := &probe.Probe{
			Iface:   iface,
			Packet:  frame,
			Matcher: matcher,
			Timeout: *probeTimeout,
			Count:   *count,
		}

		responses, err := p.Run()
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe: %v\n", err)
			os.Exit(1)
		}

		fmt.Printf("\n--- %d response(s) ---\n\n", len(responses))
		for i, r := range responses {
			printResponse(i+1, r)
		}
		if len(responses) == 0 {
			fmt.Println("no matching responses received (timeout)")
		}
		return
	}

	// Step 4 – send loop.
	for {
		var frame []byte

		switch *pktType {
		case "tcp":
			frame, err = buildTCPFrame(uint16(ethType))
		case "udp":
			frame, err = buildUDPFrame(uint16(ethType))
		case "icmp":
			frame, err = buildICMPFrame(uint16(ethType))
		case "ospf":
			frame, err = buildOSPFFrame(uint16(ethType))
		case "arp":
			frame, err = buildARPFrame(srcMAC, uint16(ethType))
		case "ethernet":
			frame, err = buildEthOnly(srcMAC, uint16(ethType))
		default:
			fmt.Fprintf(os.Stderr, "unknown type: %s\n", *pktType)
			os.Exit(1)
		}

		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}

		if *hexDump || *outputHex {
			hexDumpBytes(frame)
		}

		if *hexDump {
			fmt.Println()
			break
		}

		// Step 5 – transmit on the wire.
		switch *pktType {
		case "arp", "ethernet":
			if err := socket.SendEthernet(iface, frame); err != nil {
				fmt.Fprintf(os.Stderr, "send Ethernet: %v\n", err)
			}
		default:
			dstIP := net.ParseIP(*ipDst)
			if dstIP == nil || dstIP.To4() == nil {
				fmt.Fprintf(os.Stderr, "invalid ip-dst: %s\n", *ipDst)
				os.Exit(1)
			}
			if err := socket.SendIPv4(iface, frame, dstIP); err != nil {
				fmt.Fprintf(os.Stderr, "send IP: %v\n", err)
			}
		}

		// Decrement the send counter.  0 means infinite.
		if *count != 0 {
			*count--
			if *count <= 0 {
				break
			}
		}
		if *delay > 0 {
			time.Sleep(*delay)
		}
	}
}

// resolveInterface returns the network interface to use.
// If --iface was given, that interface is used directly.
// Otherwise the first non-loopback, UP interface with addresses is selected.
func resolveInterface() (*net.Interface, error) {
	if *ifaceName != "" {
		return net.InterfaceByName(*ifaceName)
	}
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

// ifaceIP returns the first IPv4 address assigned to iface, or "" if none.
func ifaceIP(iface *net.Interface) string {
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
			return ipNet.IP.String()
		}
	}
	return ""
}

// parseMAC converts a human-readable MAC string (e.g. "aa:bb:cc:dd:ee:ff")
// to a net.HardwareAddr.  Returns nil on parse failure.
func parseMAC(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		return nil
	}
	return m
}

func parseRequiredMAC(s, field string) (net.HardwareAddr, error) {
	m, err := net.ParseMAC(s)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", field, err)
	}
	if len(m) != 6 {
		return nil, fmt.Errorf("invalid %s: expected 6-byte MAC", field)
	}
	return m, nil
}

func sourceMAC(defaultMAC []byte) (net.HardwareAddr, error) {
	if *ethSrc == "" {
		return net.HardwareAddr(defaultMAC), nil
	}
	return parseRequiredMAC(*ethSrc, "eth-src")
}

func ipv4(s, field string) (net.IP, error) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("%s must be an IPv4 address", field)
	}
	return ip.To4(), nil
}

func uint16Field(v int, field string) (uint16, error) {
	if v < 0 || v > 0xffff {
		return 0, fmt.Errorf("%s must be in range 0-65535", field)
	}
	return uint16(v), nil
}

func uint8Field(v int, field string) (uint8, error) {
	if v < 0 || v > 0xff {
		return 0, fmt.Errorf("%s must be in range 0-255", field)
	}
	return uint8(v), nil
}

func uint32Field(v int, field string) (uint32, error) {
	if v < 0 || uint64(v) > 0xffffffff {
		return 0, fmt.Errorf("%s must be in range 0-4294967295", field)
	}
	return uint32(v), nil
}

func dscpField(v int) (uint8, error) {
	if v < 0 || v > 63 {
		return 0, fmt.Errorf("ip-dscp must be in range 0-63")
	}
	return uint8(v) << 2, nil
}

func applyIPOptions(hdr *packet.IPHeader) error {
	ttl, err := uint8Field(*ipTTL, "ip-ttl")
	if err != nil {
		return err
	}
	hdr.TTL = ttl
	if *ipID != 0 {
		id, err := uint16Field(*ipID, "ip-id")
		if err != nil {
			return err
		}
		hdr.Identification = id
	} else {
		hdr.Identification = randomUint16()
	}
	tos, err := dscpField(*ipDSCP)
	if err != nil {
		return err
	}
	hdr.TOS = tos
	if !*ipDF {
		hdr.FlagsFragment &= 0xBFFF
	}
	return nil
}

// hexToBytes decodes a hex string, stripping spaces and colons.
// Returns an odd-length error if the cleaned string has an odd number of characters.
func hexToBytes(s string) ([]byte, error) {
	c := ""
	for _, c2 := range s {
		if c2 != ' ' && c2 != ':' {
			c += string(c2)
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

// parseTCPFlags parses a dash/space-separated flag string like "syn-ack-psh"
// into a bitmask matching packet.TCPFlag* constants.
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

// splitFlags splits a string on '-', '_', ',', and space characters, producing a slice
// of lower-cased flag tokens (e.g. "syn-ack" → ["syn", "ack"]).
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

// randomUint16 reads 2 bytes from crypto/rand and returns a random uint16.
func randomUint16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return uint16(b[0])<<8 | uint16(b[1])
}

// randomUint32 reads 4 bytes from crypto/rand and returns a random uint32.
func randomUint32() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// ── Packet builders ────────────────────────────────────────────────
// Ethernet/ARP builders return full layer-2 frames. IP protocol builders
// return IPv4 packets starting at the IP header for AF_INET raw sockets.

// buildEthOnly constructs a raw Ethernet frame with no upper-layer payload.
func buildEthOnly(srcMAC []byte, ethType uint16) ([]byte, error) {
	src, err := sourceMAC(srcMAC)
	if err != nil {
		return nil, err
	}
	dst := parseMAC(*ethDst)
	if *ethDst != "" && dst == nil {
		return nil, fmt.Errorf("invalid eth-dst")
	}
	if dst == nil {
		dst = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	hdr := &packet.EthernetHeader{
		DstMAC: dst,
		SrcMAC: src,
		Type:   ethType,
	}
	return packet.BuildEthernetHeader(hdr), nil
}

// buildARPFrame constructs an ARP request or reply wrapped in an
// Ethernet frame.  Requires --arp-src and --arp-dst.
func buildARPFrame(srcMAC []byte, ethType uint16) ([]byte, error) {
	src := net.HardwareAddr(srcMAC)
	if *arpSrcMAC != "" {
		m, err := parseRequiredMAC(*arpSrcMAC, "arp-src-mac")
		if err != nil {
			return nil, err
		}
		src = m
	} else if *ethSrc != "" {
		m, err := sourceMAC(srcMAC)
		if err != nil {
			return nil, err
		}
		src = m
	}
	dst := parseMAC(*ethDst)
	if *ethDst != "" && dst == nil {
		return nil, fmt.Errorf("invalid eth-dst")
	}
	if dst == nil {
		dst = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}

	srcIP, err := ipv4(*arpSrcIP, "arp-src")
	if err != nil {
		return nil, fmt.Errorf("ARP needs --arp-src and --arp-dst: %w", err)
	}
	dstIP, err := ipv4(*arpDstIP, "arp-dst")
	if err != nil {
		return nil, fmt.Errorf("ARP needs --arp-src and --arp-dst: %w", err)
	}

	op := packet.ARPOpRequest
	switch *arpOp {
	case "request":
	case "reply":
		op = packet.ARPOpReply
	default:
		return nil, fmt.Errorf("arp-op must be request or reply")
	}

	targetMAC := parseMAC(*arpDstMAC)
	if *arpDstMAC != "" && targetMAC == nil {
		return nil, fmt.Errorf("invalid arp-dst-mac")
	}
	if targetMAC == nil {
		targetMAC = net.HardwareAddr{0, 0, 0, 0, 0, 0}
	}

	arp := &packet.ARPHeader{
		HardwareType: 1, // Ethernet
		ProtocolType: 0x0800,
		HardwareLen:  6,
		ProtocolLen:  4,
		Operation:    op,
		SenderMAC:    src,
		SenderIP:     srcIP,
		TargetMAC:    targetMAC,
		TargetIP:     dstIP,
	}

	return append(packet.BuildEthernetHeader(&packet.EthernetHeader{
		DstMAC: dst, SrcMAC: src, Type: ethType,
	}), packet.BuildARP(arp)...), nil
}

// buildTCPFrame constructs a TCP segment wrapped in an IP header.
// Requires --ip-src and --ip-dst.
//
// The IP identification, TTL, DSCP, and DF flags are configured via
// the global IP flags.  Source port is random when 0.  Checksums for
// both TCP and IP are computed automatically.
func buildTCPFrame(ethType uint16) ([]byte, error) {
	srcIP, err := ipv4(*ipSrc, "ip-src")
	if err != nil {
		return nil, fmt.Errorf("TCP needs --ip-src and --ip-dst: %w", err)
	}
	dstIP, err := ipv4(*ipDst, "ip-dst")
	if err != nil {
		return nil, fmt.Errorf("TCP needs --ip-src and --ip-dst: %w", err)
	}

	srcPort, err := uint16Field(*tcpSport, "tcp-sport")
	if err != nil {
		return nil, err
	}
	dstPort, err := uint16Field(*tcpDport, "tcp-dport")
	if err != nil {
		return nil, err
	}
	if srcPort == 0 {
		srcPort = randomUint16()
	}

	seq := uint32(*tcpSeq)
	ack := uint32(*tcpAck)
	if *tcpSeq > 0xffffffff {
		return nil, fmt.Errorf("tcp-seq must be in range 0-4294967295")
	}
	if *tcpAck > 0xffffffff {
		return nil, fmt.Errorf("tcp-ack must be in range 0-4294967295")
	}
	if *tcpSeq == 0 {
		seq = randomUint32()
	}

	flags := parseTCPFlags(*tcpFlags)
	window, err := uint16Field(*tcpWindow, "tcp-window")
	if err != nil {
		return nil, err
	}
	tcp := &packet.TCPHeader{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		SeqNum:     seq,
		AckNum:     ack,
		DataOffset: 5, // 5 * 4 = 20 bytes, no options
		Flags:      flags,
		Window:     window,
	}

	var payload []byte
	if *tcpPayload != "" {
		var err error
		payload, err = hexToBytes(*tcpPayload)
		if err != nil {
			return nil, fmt.Errorf("tcp-payload: %v", err)
		}
	}

	tcp.HeaderChecksum = packet.TCPChecksum(srcIP, dstIP, tcp, payload)
	tcpBody := append(tcp.RawBytes(), payload...)

	hdr := packet.NewIPHeader(srcIP, dstIP, 6, len(tcpBody))
	if err := applyIPOptions(hdr); err != nil {
		return nil, err
	}
	hdr.HeaderChecksum = packet.Checksum(hdr.RawBytes())

	return append(hdr.RawBytes(), tcpBody...), nil
}

// buildUDPFrame constructs a UDP datagram wrapped in an IP header.
// Requires --ip-src and --ip-dst.
//
// Source port is random when 0.  UDP and IP checksums are computed
// automatically.
func buildUDPFrame(ethType uint16) ([]byte, error) {
	srcIP, err := ipv4(*ipSrc, "ip-src")
	if err != nil {
		return nil, fmt.Errorf("UDP needs --ip-src and --ip-dst: %w", err)
	}
	dstIP, err := ipv4(*ipDst, "ip-dst")
	if err != nil {
		return nil, fmt.Errorf("UDP needs --ip-src and --ip-dst: %w", err)
	}

	srcPort, err := uint16Field(*udpSport, "udp-sport")
	if err != nil {
		return nil, err
	}
	dstPort, err := uint16Field(*udpDport, "udp-dport")
	if err != nil {
		return nil, err
	}
	if srcPort == 0 {
		srcPort = randomUint16()
	}

	var payload []byte
	if *udpPayload != "" {
		var err error
		payload, err = hexToBytes(*udpPayload)
		if err != nil {
			return nil, fmt.Errorf("udp-payload: %v", err)
		}
	}

	udp := packet.NewUDPHeader(srcPort, dstPort, len(payload))
	udp.HeaderChecksum = packet.UDPChecksum(srcIP, dstIP, udp, payload)
	udpBody := append(udp.RawBytes(), payload...)

	hdr := packet.NewIPHeader(srcIP, dstIP, 17, len(udpBody))
	if err := applyIPOptions(hdr); err != nil {
		return nil, err
	}
	hdr.HeaderChecksum = packet.Checksum(hdr.RawBytes())

	return append(hdr.RawBytes(), udpBody...), nil
}

// buildICMPFrame constructs an ICMP message wrapped in an IP header.
// Requires --ip-src and --ip-dst.
//
// The ICMP checksum is computed over the ICMP header (with checksum
// zeroed) and any payload, per RFC 792.
func buildICMPFrame(ethType uint16) ([]byte, error) {
	srcIP, err := ipv4(*ipSrc, "ip-src")
	if err != nil {
		return nil, fmt.Errorf("ICMP needs --ip-src and --ip-dst: %w", err)
	}
	dstIP, err := ipv4(*ipDst, "ip-dst")
	if err != nil {
		return nil, fmt.Errorf("ICMP needs --ip-src and --ip-dst: %w", err)
	}

	var payload []byte
	if *icmpPayload != "" {
		var err error
		payload, err = hexToBytes(*icmpPayload)
		if err != nil {
			return nil, fmt.Errorf("icmp-payload: %v", err)
		}
	}

	id, err := uint16Field(*icmpID, "icmp-id")
	if err != nil {
		return nil, err
	}
	if id == 0 {
		id = randomUint16()
	}
	icmpType, err := uint8Field(*icmpTypeVal, "icmp-type")
	if err != nil {
		return nil, err
	}
	code, err := uint8Field(*icmpCode, "icmp-code")
	if err != nil {
		return nil, err
	}
	seq, err := uint16Field(*icmpSeq, "icmp-seq")
	if err != nil {
		return nil, err
	}

	icmp := &packet.ICMPHeader{
		Type:       icmpType,
		Code:       code,
		Identifier: id,
		SeqNum:     seq,
	}

	// Zero the checksum field, compute it over header + payload.
	raw := icmp.RawBytes()
	raw[2] = 0
	raw[3] = 0
	full := append(raw, payload...)
	icmp.Checksum = packet.Checksum(full)

	icmpBody := append(icmp.RawBytes(), payload...)

	hdr := packet.NewIPHeader(srcIP, dstIP, 1, len(icmpBody))
	if err := applyIPOptions(hdr); err != nil {
		return nil, err
	}
	hdr.HeaderChecksum = packet.Checksum(hdr.RawBytes())

	return append(hdr.RawBytes(), icmpBody...), nil
}

// buildOSPFFrame constructs an OSPF packet (hello, dbd, lsr, lsu, or
// lsa) wrapped in an IP header (protocol 89). Requires --ip-src and --ip-dst.
//
// OSPF Router ID defaults to --ip-src.  The OSPF header checksum is
// computed over the entire OSPF packet (header + body) per RFC 2328.
func buildOSPFFrame(ethType uint16) ([]byte, error) {
	srcIP, err := ipv4(*ipSrc, "ip-src")
	if err != nil {
		return nil, fmt.Errorf("OSPF needs --ip-src and --ip-dst: %w", err)
	}
	dstIP, err := ipv4(*ipDst, "ip-dst")
	if err != nil {
		return nil, fmt.Errorf("OSPF needs --ip-src and --ip-dst: %w", err)
	}

	// Router ID: default to srcIP if not specified.
	var rid net.IP
	if *ospfRid != "" {
		rid = net.ParseIP(*ospfRid).To4()
		if rid == nil {
			return nil, fmt.Errorf("ospf-rid must be an IPv4 address")
		}
	}
	if rid == nil || rid.Equal(net.IPv4zero) {
		rid = srcIP
	}

	aid, err := ipv4(*ospfAid, "ospf-aid")
	if err != nil {
		return nil, err
	}
	netMask, err := ipv4(*ospfNet, "ospf-net")
	if err != nil {
		return nil, err
	}

	// Map the user-friendly type string to the OSPF wire type.
	var ospfPktType uint8
	switch *ospfType {
	case "hello":
		ospfPktType = packet.OSPFTypeHello
	case "dbd":
		ospfPktType = packet.OSPFTypeDBD
	case "lsr":
		ospfPktType = packet.OSPFTypeLSR
	case "lsu":
		ospfPktType = packet.OSPFTypeLSU
	case "lsa":
		ospfPktType = packet.OSPFTypeLSAck
	default:
		return nil, fmt.Errorf("unknown ospf-type: %s (hello, dbd, lsr, lsu, lsa)", *ospfType)
	}

	// Build the OSPF body based on the packet type.
	var body []byte
	switch *ospfType {
	case "hello":
		helloNbrs := []net.IP{}
		if *ospfNbr != "" {
			for _, n := range splitCommas(*ospfNbr) {
				nIP := net.ParseIP(n).To4()
				if nIP != nil {
					helloNbrs = append(helloNbrs, nIP)
				} else {
					return nil, fmt.Errorf("invalid ospf-neighbor: %s", n)
				}
			}
		}
		helloInt, err := uint16Field(*ospfHi, "ospf-hello-int")
		if err != nil {
			return nil, err
		}
		drPri, err := uint8Field(*ospfDp, "ospf-dr-pri")
		if err != nil {
			return nil, err
		}
		deadInt, err := uint32Field(*ospfDi, "ospf-dead-int")
		if err != nil {
			return nil, err
		}
		dr, err := ipv4(*ospfDR, "ospf-dr")
		if err != nil {
			return nil, err
		}
		fdr, err := ipv4(*ospfFDR, "ospf-fdr")
		if err != nil {
			return nil, err
		}
		helloBody := &packet.OSPFHelloBody{
			NetworkMask:   netMask,
			HelloInterval: helloInt,
			Options:       0,
			RouterPri:     drPri,
			RouterDeadInt: deadInt,
			DR:            dr,
			FDR:           fdr,
			Neighbors:     helloNbrs,
		}
		body = packet.BuildHello(helloBody)

	case "dbd":
		// Minimal Database Description: MTU(2) + Options(1) + Flags(1) + IDD(4) = 8 bytes.
		body = make([]byte, 8)
		binary.BigEndian.PutUint16(body[0:2], 1500) // default MTU

	case "lsr":
		// Link-State Request: Type(4) + Link State ID(4) + Advertising Router(4).
		body = make([]byte, 12)
		binary.BigEndian.PutUint32(body[0:4], 1) // Router LSA
		binary.BigEndian.PutUint32(body[4:8], 0)
		binary.BigEndian.PutUint32(body[8:12], binary.BigEndian.Uint32(rid))

	case "lsu":
		// Link-State Update: optionally carries explicit LSA entries.
		if *ospfLSA != "" {
			lsaData, err := hexToBytes(*ospfLSA)
			if err != nil {
				return nil, fmt.Errorf("ospf-lsa: %v", err)
			}
			body = make([]byte, 4, 4+len(lsaData))
			binary.BigEndian.PutUint32(body[0:4], uint32(len(lsaData)/20))
			body = append(body, lsaData...)
		} else {
			body = make([]byte, 4)
		}

	case "lsa":
		// Link-State Acknowledgment: same body format as LSU.
		if *ospfLSA != "" {
			lsaData, err := hexToBytes(*ospfLSA)
			if err != nil {
				return nil, fmt.Errorf("ospf-lsa: %v", err)
			}
			body = lsaData
		} else {
			body = make([]byte, 40)
		}
	}

	// Build the OSPF header with a zeroed checksum.
	ospfHdr := packet.NewOSPFHeader(ospfPktType, rid, aid, len(body))
	ospfRaw := ospfHdr.RawBytes()

	// Compute the OSPF checksum over the entire OSPF packet (header + body).
	fullPacket := append(ospfRaw, body...)
	ospfHdr.Checksum = packet.Checksum(fullPacket)

	// Rebuild the header now that the checksum field is populated.
	finalHeader := ospfHdr.RawBytes()
	ospfBody := append(finalHeader, body...)

	// Wrap the OSPF packet in an IP header (protocol 89 = OSPF).
	ipHdr := packet.NewIPHeader(srcIP, dstIP, 89, len(ospfBody))
	if err := applyIPOptions(ipHdr); err != nil {
		return nil, err
	}
	ipHdr.HeaderChecksum = packet.Checksum(ipHdr.RawBytes())

	return append(ipHdr.RawBytes(), ospfBody...), nil
}

// splitCommas splits a comma-separated string into a slice of trimmed tokens.
func splitCommas(s string) []string {
	var out []string
	cur := ""
	for _, c := range s {
		if c == ',' {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
		} else {
			cur += string(c)
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

// parseVars parses a comma-separated key=value string into a map.
// Values may be unquoted. Spaces around = are stripped.
func parseVars(s string) map[string]string {
	m := make(map[string]string)
	for _, pair := range splitCommas(s) {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			m[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
	}
	return m
}

// hexDumpBytes prints a classic hex+ASCII dump of data to stdout.
// Each row shows 16 bytes: hex nibbles (grouped by 8) followed by
// a printable ASCII column (dots for non-printable bytes).
func hexDumpBytes(data []byte) {
	fmt.Println("=== Raw Packet ===")
	for i := 0; i < len(data); i += 16 {
		rem := len(data) - i
		fmt.Printf("%04x  ", i)
		for j := 0; j < 16 && j < rem; j++ {
			if j == 8 {
				fmt.Print(" ")
			}
			fmt.Printf("%02x ", data[i+j])
		}
		// Pad trailing bytes so columns line up.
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
		fmt.Println("|")
	}
	fmt.Println("==================")
}

// ── Probe helpers ──────────────────────────────────────────────────

// parseMatch parses the --match flag string into a probe.Matcher.
// Format: comma-separated key=value pairs.
//   src-ip=1.2.3.4        Match response source IP
//   dst-ip=1.2.3.4        Match response destination IP
//   proto=tcp|udp|icmp    Match IP protocol
//   src-port=80           Match response source port
//   dst-port=12345        Match response destination port
//   tcp-flags=syn-ack     TCP flags that must be set
//   tcp-flags-not=rst     TCP flags that must NOT be set
//   icmp-type=0           Match ICMP type
//   icmp-code=0           Match ICMP code
//   min-payload=10        Minimum response payload length
func parseMatch(s string) (probe.Matcher, error) {
	var m probe.Matcher
	m.ICMPType = 255 // sentinel: no restriction
	m.ICMPCode = 255

	if s == "" {
		return m, nil
	}

	for _, pair := range splitCommas(s) {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) != 2 {
			return m, fmt.Errorf("invalid match pair %q (expected key=value)", pair)
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])

		switch k {
		case "src-ip":
			ip := net.ParseIP(v).To4()
			if ip == nil {
				return m, fmt.Errorf("invalid src-ip: %s", v)
			}
			m.SrcIP = ip
		case "dst-ip":
			ip := net.ParseIP(v).To4()
			if ip == nil {
				return m, fmt.Errorf("invalid dst-ip: %s", v)
			}
			m.DstIP = ip
		case "proto":
			p, err := parseProto(v)
			if err != nil {
				return m, err
			}
			m.Proto = p
		case "src-port":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return m, fmt.Errorf("invalid src-port: %v", err)
			}
			m.SrcPort = uint16(n)
		case "dst-port":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return m, fmt.Errorf("invalid dst-port: %v", err)
			}
			m.DstPort = uint16(n)
		case "tcp-flags":
			m.TCPFlags = parseTCPFlags(v)
		case "tcp-flags-not":
			m.TCPFlagsNot = parseTCPFlags(v)
		case "icmp-type":
			n, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				return m, fmt.Errorf("invalid icmp-type: %v", err)
			}
			m.ICMPType = uint8(n)
		case "icmp-code":
			n, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				return m, fmt.Errorf("invalid icmp-code: %v", err)
			}
			m.ICMPCode = uint8(n)
		case "min-payload":
			n, err := strconv.Atoi(v)
			if err != nil {
				return m, fmt.Errorf("invalid min-payload: %v", err)
			}
			m.MinPayloadLen = n
		default:
			return m, fmt.Errorf("unknown match key %q", k)
		}
	}
	return m, nil
}

func parseProto(s string) (uint8, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return packet.IPProtoTCP, nil
	case "udp":
		return packet.IPProtoUDP, nil
	case "icmp":
		return packet.IPProtoICMP, nil
	default:
		n, err := strconv.ParseUint(s, 10, 8)
		if err != nil {
			return 0, fmt.Errorf("invalid proto %q (use tcp, udp, icmp, or number)", s)
		}
		return uint8(n), nil
	}
}

// printResponse formats and prints a single probe response.
func printResponse(n int, r *probe.Response) {
	fmt.Printf("[%d] %s → %s  proto=%d  len=%d  received=%s\n",
		n, r.SrcIP, r.DstIP, r.Proto, len(r.Raw), r.Time.Format("15:04:05.000"))

	switch r.Proto {
	case packet.IPProtoTCP:
		flags := formatTCPFlags(r.TCPFlags)
		fmt.Printf("    TCP %d → %d  flags=%s\n", r.SrcPort, r.DstPort, flags)
	case packet.IPProtoUDP:
		fmt.Printf("    UDP %d → %d\n", r.SrcPort, r.DstPort)
	case packet.IPProtoICMP:
		fmt.Printf("    ICMP type=%d code=%d\n", r.ICMPType, r.ICMPCode)
	}

	hexDumpBytes(r.Raw)
	fmt.Println()
}

// formatTCPFlags converts a TCP flags bitmask to a human-readable string like "SYN-ACK".
func formatTCPFlags(flags uint16) string {
	parts := []string{}
	if flags&packet.TCPFlagFIN != 0 {
		parts = append(parts, "FIN")
	}
	if flags&packet.TCPFlagSYN != 0 {
		parts = append(parts, "SYN")
	}
	if flags&packet.TCPFlagRST != 0 {
		parts = append(parts, "RST")
	}
	if flags&packet.TCPFlagPSH != 0 {
		parts = append(parts, "PSH")
	}
	if flags&packet.TCPFlagACK != 0 {
		parts = append(parts, "ACK")
	}
	if flags&packet.TCPFlagURG != 0 {
		parts = append(parts, "URG")
	}
	if flags&packet.TCPFlagECE != 0 {
		parts = append(parts, "ECE")
	}
	if flags&packet.TCPFlagCWR != 0 {
		parts = append(parts, "CWR")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "-")
}
