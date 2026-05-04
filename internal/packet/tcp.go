package packet

import (
	"encoding/binary"
	"net"
)

// TCP flags
const (
	TCPFlagFIN uint16 = 0x001
	TCPFlagSYN uint16 = 0x002
	TCPFlagRST uint16 = 0x004
	TCPFlagPSH uint16 = 0x008
	TCPFlagACK uint16 = 0x010
	TCPFlagURG uint16 = 0x020
	TCPFlagECE uint16 = 0x040
	TCPFlagCWR uint16 = 0x080
)

// TCP header (minimal, 20 bytes, no options).
type TCPHeader struct {
	SrcPort        uint16
	DstPort        uint16
	SeqNum         uint32
	AckNum         uint32
	DataOffset     uint8 // header length in 32-bit words (normally 5 = 20 bytes)
	Flags          uint16
	Window         uint16
	HeaderChecksum uint16
	UrgentPointer  uint16
}

// NewTCPHeader creates a minimal TCP header with the given ports and flags.
func NewTCPHeader(srcPort, dstPort uint16, flags uint16) *TCPHeader {
	return &TCPHeader{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		DataOffset: 5,
		Flags:      flags,
		Window:     65535,
	}
}

// RawBytes returns the raw 20-byte TCP header in network byte order.
func (h *TCPHeader) RawBytes() []byte {
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(buf[2:4], h.DstPort)
	binary.BigEndian.PutUint32(buf[4:8], h.SeqNum)
	binary.BigEndian.PutUint32(buf[8:12], h.AckNum)
	buf[12] = byte(h.DataOffset << 4) // high nibble = data offset
	buf[13] = byte(h.Flags)
	binary.BigEndian.PutUint16(buf[14:16], h.Window)
	binary.BigEndian.PutUint16(buf[16:18], h.HeaderChecksum)
	binary.BigEndian.PutUint16(buf[18:20], h.UrgentPointer)
	return buf
}

// TCP checksum: checksum over pseudo-header + TCP header + payload.
func TCPChecksum(ipSrc, ipDst net.IP, tcpHdr *TCPHeader, payload []byte) uint16 {
	size := 20 + len(payload)
	data := make([]byte, 0, 36+len(payload))
	// Pseudo-header
	data = append(data, ipSrc.To4()...)
	data = append(data, ipDst.To4()...)
	data = append(data, 0) // reserved
	data = append(data, 6) // IPProtoTCP
	data = append(data, byte(size>>8), byte(size&0xFF))
	// TCP header
	data = append(data, tcpHdr.RawBytes()...)
	// Payload
	data = append(data, payload...)
	return Checksum(data)
}
