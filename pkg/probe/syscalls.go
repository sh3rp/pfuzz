//go:build linux

package probe

import (
	"fmt"
	"io"
	"net"
	"runtime"
	"syscall"
	"time"
)

// rawPacketSocket creates an AF_PACKET SOCK_RAW socket bound to iface.
// This captures all Ethernet frames on the interface.
func rawPacketSocket(iface *net.Interface) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return -1, fmt.Errorf("AF_PACKET socket: %w", err)
	}

	// Bind to the interface.
	sa := &syscall.SockaddrLinklayer{
		Protocol:  htons(syscall.ETH_P_ALL),
		Ifindex:   iface.Index,
		Pkttype:   0, // host
		Halen:     6,
		Addr:      [8]byte{},
	}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return -1, fmt.Errorf("bind AF_PACKET to %s: %w", iface.Name, err)
	}

	return fd, nil
}

// readFrame reads one frame from the AF_PACKET socket with a timeout.
func readFrame(fd int, timeout time.Duration) ([]byte, error) {
	// Set socket receive timeout using setsockopt.
	tv := syscall.Timeval{
		Sec:  int64(timeout / time.Second),
		Usec: int64(timeout % time.Second / time.Microsecond),
	}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		// Fallback: use polling with a goroutine.
		return readFrameWithPoll(fd, timeout)
	}

	// Read the frame.
	buf := make([]byte, 65536)
	n, err := syscall.Read(fd, buf)
	if err != nil {
		if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
			return nil, io.EOF // timeout
		}
		return nil, err
	}
	return buf[:n], nil
}

// readFrameWithPoll is a fallback for systems where SO_RCVTIMEO doesn't work
// with AF_PACKET sockets. It uses a goroutine with a timer.
func readFrameWithPoll(fd int, timeout time.Duration) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}

	ch := make(chan result, 1)

	go func() {
		buf := make([]byte, 65536)
		n, err := syscall.Read(fd, buf)
		ch <- result{buf[:n], err}
	}()

	// Force a schedule point so the goroutine can start reading.
	runtime.Gosched()

	select {
	case res := <-ch:
		if res.err != nil {
			return nil, res.err
		}
		return res.data, nil
	case <-time.After(timeout):
		// Can't actually cancel the blocking read, but we return timeout.
		return nil, io.EOF
	}
}

func closeFD(fd int) error {
	return syscall.Close(fd)
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}
