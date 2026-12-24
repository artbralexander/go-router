package main

// The supplicant's sockets (dot1x_supp.go).

import (
	"io"
	"syscall"
)

type suppKernel struct{ out *sockFD }

func openSuppBackend() (suppBackend, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	out, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &suppKernel{out}, nil
}

func (k *suppKernel) Index(port string) int      { return sysfsIfindex(port) }
func (k *suppKernel) Link(port string) dot1xLink { return (&dot1xKernel{}).Link(port) }
func (k *suppKernel) Close()                     { _ = k.out.Close() }

func (k *suppKernel) Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	return eapolListen(port, fn)
}

func (k *suppKernel) Send(port string, pdu []byte) error {
	return eapolSend(k.out, port, k.Link(port).MAC, paeGroup, pdu)
}
