package packet

import (
	"encoding/binary"
)

// ICMP types
const (
	ICMPTypeEchoRequest = 8
	ICMPTypeEchoReply   = 0
	ICMPTypeDestUnreach = 3
	ICMPTypeTimeExceeded = 11
)

// ICMP header: 8 bytes (minimal)
type ICMPHeader struct {
	Type     uint8
	Code     uint8
	Checksum uint16 // in network byte order
	Identifier uint16 // in network byte order
	SeqNum   uint16 // in network byte order
}

// NewICMPEchoRequest creates an ICMP echo request header.
func NewICMPEchoRequest(identifier, seqNum uint16) *ICMPHeader {
	return &ICMPHeader{
		Type:       ICMPTypeEchoRequest,
		Code:       0,
		Identifier: identifier,
		SeqNum:     seqNum,
	}
}

// RawBytes returns the 8-byte ICMP header in network byte order.
func (h *ICMPHeader) RawBytes() []byte {
	buf := make([]byte, 8)
	buf[0] = h.Type
	buf[1] = h.Code
	binary.BigEndian.PutUint16(buf[2:4], h.Checksum)
	binary.BigEndian.PutUint16(buf[4:6], h.Identifier)
	binary.BigEndian.PutUint16(buf[6:8], h.SeqNum)
	return buf
}
