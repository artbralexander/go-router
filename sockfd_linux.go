//go:build linux

package main

import (
	"encoding/binary"
	"os"
	"syscall"
)

// sockFD is a raw socket run by the Go runtime's poller. Closing a descriptor with
// syscall.Close does not wake a receive that is blocked on it, and frees its number
// for reuse, so the old receive loop goes on reading whichever socket is opened next.
// Close here wakes pending receives, and the number is not released while a call
// still uses it.
type sockFD struct {
	f  *os.File
	rc syscall.RawConn
	// port is set on packet sockets that take every protocol: such a socket sees a frame
	// before the port's classifiers refuse it, so a port that must be secured with MACsec
	// needs the check here (macsecRefuses)
	port string
}

// onPort makes recvfrom pass over the frames that MACsec refuses on a port.
func (s *sockFD) onPort(port string) {
	if s.control(wantMark) == nil {
		s.port = port
	}
}

// wantMark asks for the mark of each frame, which portRecvfrom needs: Linux 5.19. A socket
// without it sees the refused frames, as it did before.
func wantMark(fd int) error {
	const soRcvMark = 75
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvMark, 1)
}

// portRecvfrom reads a frame from a packet socket of a port; n is 0 for one that MACsec
// refuses there.
func portRecvfrom(fd int, p []byte, port string) (n int, from syscall.Sockaddr, err error) {
	var oob [64]byte
	n, oobn, _, from, err := syscall.Recvmsg(fd, p, oob[:], 0)
	if err != nil {
		return n, from, err
	}
	if portRefuses(port, oob[:oobn]) {
		n = 0
	}
	return n, from, nil
}

// portRefuses judges a frame by the mark in its control messages.
func portRefuses(port string, oob []byte) bool {
	msgs, _ := syscall.ParseSocketControlMessage(oob)
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SO_MARK && len(m.Data) >= 4 {
			return macsecRefuses(port, binary.NativeEndian.Uint32(m.Data))
		}
	}
	return false
}

// newSockFD takes over fd, which it closes if it fails.
func newSockFD(fd int) (*sockFD, error) {
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "socket")
	rc, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &sockFD{f: f, rc: rc}, nil
}

func (s *sockFD) Close() error { return s.f.Close() }

// control runs a call that does not block, such as a socket option.
func (s *sockFD) control(call func(fd int) error) error {
	var cerr error
	if err := s.rc.Control(func(fd uintptr) { cerr = call(int(fd)) }); err != nil {
		return err
	}
	return cerr
}

// read and write run a call until it no longer reports EAGAIN, waiting on the poller.
func (s *sockFD) read(call func(fd int) error) error  { return s.io(s.rc.Read, call) }
func (s *sockFD) write(call func(fd int) error) error { return s.io(s.rc.Write, call) }

func (s *sockFD) io(wait func(func(uintptr) bool) error, call func(fd int) error) error {
	var cerr error
	if err := wait(func(fd uintptr) bool {
		cerr = call(int(fd))
		return cerr != syscall.EAGAIN
	}); err != nil {
		return err
	}
	return cerr
}

func (s *sockFD) sendto(p []byte, to syscall.Sockaddr) error {
	return s.write(func(fd int) error { return syscall.Sendto(fd, p, 0, to) })
}

func (s *sockFD) recvfrom(p []byte) (n int, from syscall.Sockaddr, err error) {
	for {
		err = s.read(func(fd int) (e error) {
			if s.port != "" {
				n, from, e = portRecvfrom(fd, p, s.port)
			} else {
				n, from, e = syscall.Recvfrom(fd, p, 0)
			}
			return e
		})
		if err != nil || n > 0 || s.port == "" {
			return n, from, err
		}
	}
}
