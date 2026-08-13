package socket

import (
	"fmt"
	"net"
	"syscall"
)

// SendIPv4 sends a pre-built packet (IP header + TCP/UDP/ICMP payload)
// through a raw socket (AF_INET, IPPROTO_RAW).
// The caller must supply the full packet with IP header at offset 0.
func SendIPv4(iface *net.Interface, packet []byte, dst net.IP) error {
	if len(packet) < 20 {
		return fmt.Errorf("packet too short for IPv4: %d bytes", len(packet))
	}
	if dst.To4() == nil {
		return fmt.Errorf("destination is not IPv4: %s", dst)
	}

	// Create raw socket: AF_INET, SOCK_RAW, IPPROTO_RAW (255)
	// This means the kernel won't add an IP header — we supply one.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, 255)
	if err != nil {
		return fmt.Errorf("socket(AF_INET, SOCK_RAW, IPPROTO_RAW): %w", err)
	}
	defer syscall.Close(fd)

	// Set IP_HDRINCL so the kernel doesn't overwrite our IP header
	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		return fmt.Errorf("setsockopt IP_HDRINCL: %w", err)
	}

	// Bind to the specified interface
	if err := syscall.SetsockoptString(fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface.Name); err != nil {
		return fmt.Errorf("SO_BINDTODEVICE %s: %w", iface.Name, err)
	}

	// Resolve destination IP to sockaddr_in
	dstInet := &syscall.SockaddrInet4{Port: 0} // port meaningless for raw IP
	copy(dstInet.Addr[:], dst.To4())

	if err := syscall.Sendto(fd, packet, 0, dstInet); err != nil {
		return fmt.Errorf("sendto: %w", err)
	}

	return nil
}

// SendEthernet sends a full Ethernet frame via an AF_PACKET raw socket bound
// to the interface.
func SendEthernet(iface *net.Interface, frame []byte) error {
	if len(frame) < 14 {
		return fmt.Errorf("frame too short for Ethernet: %d bytes", len(frame))
	}

	etherType := binaryBigEndianUint16(frame[12:14])
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(etherType)))
	if err != nil {
		return fmt.Errorf("socket(AF_PACKET, SOCK_RAW): %w", err)
	}
	defer syscall.Close(fd)

	sa := &syscall.SockaddrLinklayer{
		Protocol: htons(etherType),
		Ifindex:  iface.Index,
		Halen:    6,
	}
	copy(sa.Addr[:], frame[0:6])

	if err := syscall.Sendto(fd, frame, 0, sa); err != nil {
		return fmt.Errorf("sendto (AF_PACKET): %w", err)
	}

	return nil
}

// SendARP sends a full Ethernet frame (14-byte Ethernet header + 28-byte ARP)
// via an AF_PACKET raw socket bound to the interface.
func SendARP(iface *net.Interface, packet []byte) error {
	return SendEthernet(iface, packet)
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func binaryBigEndianUint16(b []byte) uint16 {
	return uint16(b[0])<<8 | uint16(b[1])
}
