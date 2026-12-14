//go:build linux

package main

import (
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
	err = s.read(func(fd int) (e error) {
		n, from, e = syscall.Recvfrom(fd, p, 0)
		return e
	})
	return n, from, err
}
