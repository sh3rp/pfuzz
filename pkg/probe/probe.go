// Package probe provides send-and-wait functionality for network probes.
//
// It sends a crafted packet and listens for a response, optionally
// filtering by protocol fields (TCP flags, ICMP type, ports, IPs).
package probe

import (
	"fmt"
	"net"
	"sync"
	"time"

	"pfuzz/pkg/packet"
	"pfuzz/pkg/socket"
)

// Matcher defines criteria a response packet must satisfy.
// All non-zero/non-nil fields are AND-ed together.
type Matcher struct {
	// SrcIP must match the response source IP (exact).
	SrcIP net.IP
	// DstIP must match the response destination IP (exact).
	DstIP net.IP

	// Proto restricts to a specific IP protocol.
	// 0 means no restriction. Use packet.IPProtoTCP (6), UDP (17), ICMP (1), etc.
	Proto uint8

	// SrcPort must match the response source port (L4). 0 = no restriction.
	SrcPort uint16
	// DstPort must match the response destination port (L4). 0 = no restriction.
	DstPort uint16

	// TCPFlags must be set in the response.  0 = no restriction.
	TCPFlags uint16
	// TCPFlagsNot must NOT be set in the response.  0 = no restriction.
	TCPFlagsNot uint16

	// ICMPType must match.  255 = no restriction.
	ICMPType uint8
	// ICMPCode must match.  255 = no restriction.
	ICMPCode uint8

	// MinPayloadLen requires the response payload (after L4 header) to be at least this many bytes.
	MinPayloadLen int
}

// IsEmpty reports whether the matcher has no criteria set.
func (m *Matcher) IsEmpty() bool {
	return m.SrcIP == nil &&
		m.DstIP == nil &&
		m.Proto == 0 &&
		m.SrcPort == 0 &&
		m.DstPort == 0 &&
		m.TCPFlags == 0 &&
		m.TCPFlagsNot == 0 &&
		m.ICMPType == 255 &&
		m.ICMPCode == 255 &&
		m.MinPayloadLen == 0
}

// Probe holds the configuration for a single send-and-wait probe.
type Probe struct {
	// Iface is the network interface to send on and listen through.
	Iface *net.Interface
	// Packet is the raw packet bytes to send (IP header at offset 0 for IP protocols).
	Packet []byte
	// Matcher defines which responses to accept.
	Matcher
	// Timeout controls how long to wait for a response. Defaults to 5s if zero.
	Timeout time.Duration
	// Count is how many matching responses to collect. 0 or 1 = one, -1 = infinite (until timeout).
	Count int
	// DryRun skips the actual send; only listens for packets matching the criteria.
	DryRun bool
}

// Response is a captured response packet with parsed header information.
type Response struct {
	// Raw is the full captured frame (Ethernet header + IP header + payload).
	Raw []byte
	// SrcIP is the source IP from the response.
	SrcIP net.IP
	// DstIP is the destination IP from the response.
	DstIP net.IP
	// Proto is the IP protocol number.
	Proto uint8
	// SrcPort is the source port (TCP/UDP). 0 if not applicable.
	SrcPort uint16
	// DstPort is the destination port (TCP/UDP). 0 if not applicable.
	DstPort uint16
	// TCPFlags are the TCP flags from the response. 0 if not TCP.
	TCPFlags uint16
	// ICMPType is the ICMP type. 0 if not ICMP.
	ICMPType uint8
	// ICMPCode is the ICMP code. 0 if not ICMP.
	ICMPCode uint8
	// Time is when the response was received.
	Time time.Time
}

// Run sends the probe packet and waits for matching responses.
// Returns collected responses or an error (timeout, socket error, etc.).
func (p *Probe) Run() ([]*Response, error) {
	if p.Timeout == 0 {
		p.Timeout = 5 * time.Second
	}

	// Send the probe packet (unless dry-run).
	if !p.DryRun {
		if err := p.send(); err != nil {
			return nil, fmt.Errorf("send probe: %w", err)
		}
	}

	// Listen for responses.
	return p.listen()
}

func (p *Probe) send() error {
	// Determine destination IP from the packet for AF_INET raw socket send.
	if len(p.Packet) < 20 {
		return fmt.Errorf("packet too short for IPv4 header")
	}
	ver := p.Packet[0] >> 4
	if ver != 4 {
		// For non-IPv4 (e.g., raw Ethernet frames), use Ethernet send.
		return socket.SendEthernet(p.Iface, p.Packet)
	}
	dstIP := net.IP(p.Packet[16:20])
	if dstIP.To4() == nil {
		return fmt.Errorf("invalid IPv4 destination in packet")
	}
	return socket.SendIPv4(p.Iface, p.Packet, dstIP)
}

func (p *Probe) listen() ([]*Response, error) {
	deadline := time.Now().Add(p.Timeout)
	responses := make([]*Response, 0)

	conn, err := newCaptureSocket(p.Iface)
	if err != nil {
		return nil, fmt.Errorf("create capture socket: %w", err)
	}
	defer conn.close()

	for time.Now().Before(deadline) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}

		frame, err := conn.read(remaining)
		if err != nil {
			return responses, fmt.Errorf("capture read: %w", err)
		}

		resp, err := parseResponse(frame)
		if err != nil {
			// Skip frames we can't parse.
			continue
		}

		if p.matches(resp) {
			responses = append(responses, resp)
			if p.Count > 0 && len(responses) >= p.Count {
				break
			}
		}
	}

	return responses, nil
}

// matches checks if a response satisfies all matcher criteria.
func (p *Probe) matches(resp *Response) bool {
	m := &p.Matcher

	if m.SrcIP != nil && !resp.SrcIP.Equal(m.SrcIP) {
		return false
	}
	if m.DstIP != nil && !resp.DstIP.Equal(m.DstIP) {
		return false
	}
	if m.Proto != 0 && resp.Proto != m.Proto {
		return false
	}
	if m.SrcPort != 0 && resp.SrcPort != m.SrcPort {
		return false
	}
	if m.DstPort != 0 && resp.DstPort != m.DstPort {
		return false
	}
	if m.TCPFlags != 0 && (resp.TCPFlags&m.TCPFlags) != m.TCPFlags {
		return false
	}
	if m.TCPFlagsNot != 0 && (resp.TCPFlags&m.TCPFlagsNot) != 0 {
		return false
	}
	if m.ICMPType != 255 && resp.ICMPType != m.ICMPType {
		return false
	}
	if m.ICMPCode != 255 && resp.ICMPCode != m.ICMPCode {
		return false
	}
	if m.MinPayloadLen > 0 {
		payloadLen := len(resp.Raw) - getHeaderLen(resp)
		if payloadLen < m.MinPayloadLen {
			return false
		}
	}
	return true
}

func getHeaderLen(resp *Response) int {
	// Ethernet (14) + IP header
	if len(resp.Raw) < 34 {
		return len(resp.Raw)
	}
	ipHL := int(resp.Raw[14]&0x0F) * 4 // IHL in 32-bit words
	base := 14 + ipHL
	switch resp.Proto {
	case packet.IPProtoTCP:
		return base + 20 // minimal TCP header
	case packet.IPProtoUDP:
		return base + 8 // UDP header
	case packet.IPProtoICMP:
		return base + 8 // minimal ICMP header
	default:
		return base
	}
}

// ── Capture socket (AF_PACKET raw socket for promiscuous capture) ──

type captureSocket struct {
	fd   int
	conn *net.IPConn // fallback
	mu   sync.Mutex
}

func newCaptureSocket(iface *net.Interface) (*captureSocket, error) {
	// Use AF_PACKET SOCK_RAW to capture all frames on the interface.
	fd, err := rawPacketSocket(iface)
	if err != nil {
		return nil, err
	}
	return &captureSocket{fd: fd}, nil
}

func (cs *captureSocket) read(timeout time.Duration) ([]byte, error) {
	return readFrame(cs.fd, timeout)
}

func (cs *captureSocket) close() error {
	return closeFD(cs.fd)
}

// ── Response parsing ──

func parseResponse(frame []byte) (*Response, error) {
	if len(frame) < 34 {
		return nil, fmt.Errorf("frame too short: %d bytes", len(frame))
	}

	resp := &Response{
		Raw:  frame,
		Time: time.Now(),
	}

	// Parse IP header (offset 14 for Ethernet).
	ipOffset := 14
	ver := frame[ipOffset] >> 4
	if ver != 4 {
		return nil, fmt.Errorf("not IPv4: version %d", ver)
	}

	resp.Proto = frame[ipOffset+9]
	resp.SrcIP = net.IP(frame[ipOffset+12 : ipOffset+16])
	resp.DstIP = net.IP(frame[ipOffset+16 : ipOffset+20])

	ipHL := int(frame[ipOffset]&0x0F) * 4
	l4Offset := ipOffset + ipHL

	switch resp.Proto {
	case packet.IPProtoTCP:
		if l4Offset+20 > len(frame) {
			return nil, fmt.Errorf("TCP header truncated")
		}
		resp.SrcPort = uint16(frame[l4Offset])<<8 | uint16(frame[l4Offset+1])
		resp.DstPort = uint16(frame[l4Offset+2])<<8 | uint16(frame[l4Offset+3])
		// TCP flags are at offset 13 from TCP header start, but only the low 8 bits + bit 0 of offset 12
		resp.TCPFlags = uint16(frame[l4Offset+13]) | ((uint16(frame[l4Offset+12])&0x01) << 8)

	case packet.IPProtoUDP:
		if l4Offset+8 > len(frame) {
			return nil, fmt.Errorf("UDP header truncated")
		}
		resp.SrcPort = uint16(frame[l4Offset])<<8 | uint16(frame[l4Offset+1])
		resp.DstPort = uint16(frame[l4Offset+2])<<8 | uint16(frame[l4Offset+3])

	case packet.IPProtoICMP:
		if l4Offset+8 > len(frame) {
			return nil, fmt.Errorf("ICMP header truncated")
		}
		resp.ICMPType = frame[l4Offset]
		resp.ICMPCode = frame[l4Offset+1]
	}

	return resp, nil
}
