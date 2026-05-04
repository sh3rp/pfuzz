package packet

import (
	"encoding/binary"
	"net"
)

// IP Protocol numbers
const (
	IPProtoICMP  = 1
	IPProtoTCP   = 6
	IPProtoUDP   = 17
)

// IP header — minimal 20 bytes, no options.
type IPHeader struct {
	VersionIHL     uint8   // version (4 bits) + IHL (4 bits)
	TOS            uint8   // type of service
	TotalLength    uint16  // total length in bytes (network byte order)
	Identification uint16  // identification
	FlagsFragment  uint16  // flags + fragment offset
	TTL            uint8
	Protocol       uint8
	HeaderChecksum uint16  // in network byte order
	SrcIP          net.IP
	DstIP          net.IP
}

// NewIPHeader creates a minimal IPv4 header.
func NewIPHeader(src, dst net.IP, protocol uint8, payloadLen int) *IPHeader {
	return &IPHeader{
		VersionIHL:    0x45, // IPv4, 20-byte header
		TOS:           0,
		TotalLength:   uint16(20 + payloadLen),
		Identification: 0,
		FlagsFragment: 0x4000, // DF flag
		TTL:           64,
		Protocol:      protocol,
		HeaderChecksum: 0,
		SrcIP:         src,
		DstIP:         dst,
	}
}

// RawBytes returns the 20-byte IP header in network byte order.
func (h *IPHeader) RawBytes() []byte {
	buf := make([]byte, 20)
	buf[0] = h.VersionIHL
	buf[1] = h.TOS
	binary.BigEndian.PutUint16(buf[2:4], h.TotalLength)
	binary.BigEndian.PutUint16(buf[4:6], h.Identification)
	binary.BigEndian.PutUint16(buf[6:8], h.FlagsFragment)
	buf[8] = h.TTL
	buf[9] = h.Protocol
	binary.BigEndian.PutUint16(buf[10:12], h.HeaderChecksum)
	copy(buf[12:16], h.SrcIP.To4())
	copy(buf[16:20], h.DstIP.To4())
	return buf
}

// Checksum computes the standard IP checksum over the given data.
func Checksum(data []byte) uint16 {
	sum := uint32(0)
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xFFFF {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return uint16(^sum)
}
