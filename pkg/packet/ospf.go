package packet

import (
	"encoding/binary"
	"net"
)

// OSPF packet types
const (
	OSPFTypeHello = 1
	OSPFTypeDBD   = 2
	OSPFTypeLSR   = 3
	OSPFTypeLSU   = 4
	OSPFTypeLSAck = 5
)

// OSPF header — 24 bytes fixed part.
type OSPFHeader struct {
	Version   uint8  // 2 for OSPFv2
	Type      uint8  // 1–5
	PacketLen uint16 // total packet length (header + body)
	RouterID  uint32 // 4 bytes
	AreaID    uint32 // 0.0.0.0 for backbone
	Checksum  uint16 // computed over entire OSPF packet (header zeroed)
	AuthType  uint16 // 0 = null
	AuthData  [8]byte
}

// NewOSPFHeader creates an OSPFv2 header.
func NewOSPFHeader(pktType uint8, routerID net.IP, areaID net.IP, bodyLen int) *OSPFHeader {
	return &OSPFHeader{
		Version:   2,
		Type:      pktType,
		PacketLen: uint16(24 + bodyLen),
		RouterID:  binary.BigEndian.Uint32(routerID.To4()),
		AreaID:    binary.BigEndian.Uint32(areaID.To4()),
		Checksum:  0,
		AuthType:  0,
	}
}

// RawBytes returns the 24-byte OSPF header in network byte order.
func (h *OSPFHeader) RawBytes() []byte {
	buf := make([]byte, 24)
	buf[0] = h.Version
	buf[1] = h.Type
	binary.BigEndian.PutUint16(buf[2:4], h.PacketLen)
	binary.BigEndian.PutUint32(buf[4:8], h.RouterID)
	binary.BigEndian.PutUint32(buf[8:12], h.AreaID)
	binary.BigEndian.PutUint16(buf[12:14], h.Checksum)
	binary.BigEndian.PutUint16(buf[14:16], h.AuthType)
	copy(buf[16:24], h.AuthData[:])
	return buf
}

// OSPFHelloBody is a minimal Hello packet body.
// The full body also supports trailing Neighbor IDs.
type OSPFHelloBody struct {
	NetworkMask   net.IP   // Interface subnet mask
	HelloInterval uint16   // Hello interval in seconds
	Options       uint8    // Options
	RouterPri     uint8    // Router priority (0–255)
	RouterDeadInt uint32   // Dead interval in seconds
	DR            net.IP   // Designated router
	FDR           net.IP   // Foreign DR
	Neighbors     []net.IP // Neighbor router IDs
}

// BuildHello serializes the Hello body.
func BuildHello(h *OSPFHelloBody) []byte {
	// Fixed part: 20 bytes (NetworkMask through FDR).
	// Neighbor router IDs follow directly as 4-byte entries.
	neighBytes := len(h.Neighbors) * 4
	buf := make([]byte, 20+neighBytes)

	copy(buf[0:4], h.NetworkMask.To4())
	binary.BigEndian.PutUint16(buf[4:6], h.HelloInterval)
	buf[6] = h.Options
	buf[7] = h.RouterPri
	binary.BigEndian.PutUint32(buf[8:12], h.RouterDeadInt)
	copy(buf[12:16], h.DR.To4())
	copy(buf[16:20], h.FDR.To4())

	for i, n := range h.Neighbors {
		copy(buf[20+i*4:20+i*4+4], n.To4())
	}

	return buf
}

// OSPFDBDBody is a minimal Database Description packet body.
type OSPFDBDBody struct {
	InterfaceMTU uint16
	Options      uint8
	Flags        uint8    // I, M, MS bits
	IDD          uint32   // Initial DBD sequence number
	LSRs         []uint32 // Link State Request entries (4-byte RouterIDs)
}

// BuildDBD serializes a DBD body.
func BuildDBD(d *OSPFDBDBody) []byte {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint16(buf[0:2], d.InterfaceMTU)
	buf[2] = d.Options
	buf[3] = d.Flags
	binary.BigEndian.PutUint32(buf[4:8], d.IDD)
	return buf
}

// OSPF LSU body (minimal) — just a sequence of LSAs.
// Each LSA is LSAge(2) + Options(1) + Type(1) + LSID(4) + AdvRouter(4) +
// SeqNum(4) + Checksum(2) + Length(2) = 20 bytes minimum.
type OSPFLSA struct {
	LSAge             uint16
	Options           uint8
	LSType            uint8
	LinkStateID       net.IP
	AdvertisingRouter uint32
	SeqNum            uint32
	Checksum          uint16
	Length            uint16
}

func BuildLSA(l *OSPFLSA) []byte {
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:2], l.LSAge)
	buf[2] = l.Options
	buf[3] = l.LSType
	copy(buf[4:8], l.LinkStateID.To4())
	binary.BigEndian.PutUint32(buf[8:12], l.AdvertisingRouter)
	binary.BigEndian.PutUint32(buf[12:16], l.SeqNum)
	binary.BigEndian.PutUint16(buf[16:18], l.Checksum)
	binary.BigEndian.PutUint16(buf[18:20], l.Length)
	return buf
}
