package packet

import (
	"encoding/binary"
	"net"
)

// EtherType constants
const (
	EtherTypeIPv4 uint16 = 0x0800
	EtherTypeARP  uint16 = 0x0806
	EtherTypeIPv6 uint16 = 0x86DD
)

// Ethernet header: 14 bytes
type EthernetHeader struct {
	DstMAC net.HardwareAddr // 6 bytes
	SrcMAC net.HardwareAddr // 6 bytes
	Type   uint16           // 2 bytes (network byte order)
}

// BuildEthernetHeader serializes the Ethernet header into bytes (network byte order).
func BuildEthernetHeader(h *EthernetHeader) []byte {
	buf := make([]byte, 14)
	copy(buf[0:6], h.DstMAC)
	copy(buf[6:12], h.SrcMAC)
	binary.BigEndian.PutUint16(buf[12:14], h.Type)
	return buf
}
