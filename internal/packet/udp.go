package packet

import (
	"encoding/binary"
	"net"
)

// UDP header: 8 bytes
type UDPHeader struct {
	SrcPort      uint16
	DstPort      uint16
	Length       uint16 // header + payload
	HeaderChecksum uint16
}

// NewUDPHeader creates a UDP header for the given ports and payload size.
func NewUDPHeader(srcPort, dstPort uint16, payloadLen int) *UDPHeader {
	totalLen := 8 + payloadLen
	return &UDPHeader{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(totalLen),
	}
}

// RawBytes returns the 8-byte UDP header in network byte order.
func (h *UDPHeader) RawBytes() []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint16(buf[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(buf[2:4], h.DstPort)
	binary.BigEndian.PutUint16(buf[4:6], h.Length)
	binary.BigEndian.PutUint16(buf[6:8], h.HeaderChecksum)
	return buf
}

// UDPChecksum computes the UDP checksum over pseudo-header + header + payload.
func UDPChecksum(ipSrc, ipDst net.IP, udpHdr *UDPHeader, payload []byte) uint16 {
	data := make([]byte, 0, 36+len(payload))
	data = append(data, ipSrc.To4()...)
	data = append(data, ipDst.To4()...)
	data = append(data, 0)        // reserved
	data = append(data, IPProtoUDP)
	data = append(data, byte(udpHdr.Length>>8), byte(udpHdr.Length&0xFF))
	data = append(data, udpHdr.RawBytes()...)
	data = append(data, payload...)
	return Checksum(data)
}
