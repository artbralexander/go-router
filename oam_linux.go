package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"
)

type oamKernel struct {
	s    *sockFD
	be   tcBackend
	idx  int
	mu   sync.Mutex // the socket's mark and priority belong to the frame being sent
	to   int
	mark int
	set  bool
}

// openOAM makes the device oam0, puts the sending program on it and opens the socket.
func openOAM() (oamIO, error) {
	links, err := dummyLinks(execRunner)
	if err != nil {
		return nil, err
	}
	if l, ok := links[oamDevName]; ok && l.Alias != oamDevAlias {
		return nil, fmt.Errorf("%s exists and is not bgprouter's", oamDevName)
	} else if ok {
		if err := greLink(execRunner, "delete", "dev", oamDevName); err != nil {
			return nil, err
		}
	}
	if err := greLink(execRunner, "add", "name", oamDevName, "type", "dummy"); err != nil {
		return nil, err
	}
	fail := func(err error) (oamIO, error) {
		_ = greLink(execRunner, "delete", "dev", oamDevName)
		return nil, err
	}
	if err := greLink(execRunner, "set", "dev", oamDevName, "alias", oamDevAlias, "mtu", "9216", "arp", "off", "addrgenmode", "none"); err != nil {
		return fail(err)
	}
	if err := greLink(execRunner, "set", "dev", oamDevName, "up"); err != nil {
		return fail(err)
	}
	ni, err := net.InterfaceByName(oamDevName)
	if err != nil {
		return fail(err)
	}
	k := &oamKernel{idx: ni.Index}
	if k.be, err = openTCBackend(); err != nil {
		return fail(err)
	}
	if err = k.be.Load(nil, oamProgs); err == nil {
		err = k.be.Attach(0, oamDevName)
	}
	if err == nil {
		k.s, err = openOAMSocket(k.idx)
	}
	if err != nil {
		k.be.Close()
		return fail(err)
	}
	return k, nil
}

func openOAMSocket(idx int) (*sockFD, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 1<<20)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1)
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet bind: %w", err)
	}
	return newSockFD(fd)
}

func (k *oamKernel) Index() int {
	if ni, err := net.InterfaceByName(oamDevName); err == nil && ni.Index == k.idx {
		return k.idx
	}
	return 0
}

func (k *oamKernel) Send(ifindex, mark int, frame []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.set || k.to != ifindex || k.mark != mark {
		if err := k.s.control(func(fd int) error {
			if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_MARK, mark); err != nil {
				return err
			}
			return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_PRIORITY, ifindex)
		}); err != nil {
			k.set = false
			return err
		}
		k.to, k.mark, k.set = ifindex, mark, true
	}
	var a [8]byte
	copy(a[:], frame[:6])
	return k.s.sendto(frame, &syscall.SockaddrLinklayer{Ifindex: k.idx, Halen: 6, Addr: a, Protocol: htons(binary.BigEndian.Uint16(frame[12:]))})
}

func (k *oamKernel) Recv(b []byte) (int, time.Time, error) {
	var oob [128]byte
	for {
		var n, oobn int
		var from syscall.Sockaddr
		if err := k.s.read(func(fd int) (err error) {
			n, oobn, _, from, err = syscall.Recvmsg(fd, b, oob[:], 0)
			return err
		}); err != nil {
			return 0, time.Time{}, err
		}
		if l, ok := from.(*syscall.SockaddrLinklayer); ok && l.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		return n, oamStamp(oob[:oobn]), nil
	}
}

// oamStamp is when the kernel took the frame; the clock now if it does not say.
func oamStamp(oob []byte) time.Time {
	msgs, _ := syscall.ParseSocketControlMessage(oob)
	for _, m := range msgs {
		if m.Header.Level == syscall.SOL_SOCKET && m.Header.Type == syscall.SO_TIMESTAMPNS && len(m.Data) >= 16 {
			return time.Unix(int64(binary.NativeEndian.Uint64(m.Data)), int64(binary.NativeEndian.Uint64(m.Data[8:])))
		}
	}
	return time.Now()
}

func (k *oamKernel) Close() error {
	err := k.s.Close()
	k.be.Close()
	if l, e := dummyLinks(execRunner); e == nil && l[oamDevName].Alias == oamDevAlias {
		if e := greLink(execRunner, "delete", "dev", oamDevName); err == nil {
			err = e
		}
	}
	return err
}
