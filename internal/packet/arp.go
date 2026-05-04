package packet

import (
	"encoding/binary"
	"net"
)

// ARP opcodes
const (
	ARPOpRequest uint16 = 1
	ARPOpReply   uint16 = 2
)

// ARP header: 28 bytes
type ARPHeader struct {
	HardwareType    uint16 // 2 bytes — 1 for Ethernet
	ProtocolType    uint16 // 2 bytes — 0x0800 for IPv4
	HardwareLen     uint8  // 1 byte  — 6
	ProtocolLen     uint8  // 1 byte  — 4
	Operation       uint16 // 2 bytes
	SenderMAC       net.HardwareAddr // 6 bytes
	SenderIP        net.IP           // 4 bytes (big-endian)
	TargetMAC       net.HardwareAddr // 6 bytes (all zeros for request)
	TargetIP        net.IP           // 4 bytes (big-endian)
}

// BuildARP serializes the full ARP payload (28 bytes).
func BuildARP(a *ARPHeader) []byte {
	buf := make([]byte, 28)
	binary.BigEndian.PutUint16(buf[0:2], a.HardwareType)
	binary.BigEndian.PutUint16(buf[2:4], a.ProtocolType)
	buf[4] = a.HardwareLen
	buf[5] = a.ProtocolLen
	binary.BigEndian.PutUint16(buf[6:8], a.Operation)
	copy(buf[8:14], a.SenderMAC)
	copy(buf[14:18], a.SenderIP.To4())
	copy(buf[18:24], a.TargetMAC)
	copy(buf[24:28], a.TargetIP.To4())
	return buf
}
