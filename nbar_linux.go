//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
)

// The kernel side of application recognition: the nfnetlink_log group that the copied
// packets come through, each with its connection, and the labels written back.

const (
	nfulnlMsgPacket = 4 << 8
	nfulnlMsgConfig = 4<<8 | 1

	nfulaCfgCmd    = 1
	nfulaCfgMode   = 2
	nfulaCfgQThr   = 5
	nfulaCfgFlags  = 6
	nfulCmdBind    = 1
	nfulCopyPacket = 2
	nfulFlagCT     = 4
)

// runNBARLog hands over the copied packets until ctx ends; lost is told when the kernel
// had to drop some.
func runNBARLog(ctx context.Context, packet func([]byte, *CTEntry), lost func()) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("nfnetlink_log socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 8<<20)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("nfnetlink_log socket: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return err
	}
	defer s.Close()
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	configs := []struct {
		what string
		typ  uint16
		data []byte
	}{
		{"join the group", nfulaCfgCmd, []byte{nfulCmdBind}},
		{"copy packets", nfulaCfgMode, append(be32(nbarSnaplen), nfulCopyPacket, 0)},
		{"send at once", nfulaCfgQThr, be32(1)},
		{"connections with the packets", nfulaCfgFlags, be16(nfulFlagCT)},
	}
	for i, c := range configs {
		body := rtattr([]byte{0, 0, nbarLogGroup >> 8, nbarLogGroup & 0xff}, c.typ, c.data)
		b := binary.NativeEndian.AppendUint32(nil, uint32(syscall.NLMSG_HDRLEN+len(body)))
		b = binary.NativeEndian.AppendUint16(b, nfulnlMsgConfig)
		b = binary.NativeEndian.AppendUint16(b, syscall.NLM_F_REQUEST|syscall.NLM_F_ACK)
		b = binary.NativeEndian.AppendUint32(b, uint32(i+1))
		b = append(append(b, 0, 0, 0, 0), body...)
		if err := s.write(func(fd int) error {
			return syscall.Sendto(fd, b, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
		}); err != nil {
			return fmt.Errorf("nfnetlink_log: %s: %w", c.what, err)
		}
	}
	buf := make([]byte, 1<<17)
	for {
		var n int
		err := s.read(func(fd int) (e error) {
			n, _, e = syscall.Recvfrom(fd, buf, 0)
			return e
		})
		if ctx.Err() != nil {
			return nil
		}
		if err == syscall.ENOBUFS {
			lost()
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("nfnetlink_log: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case syscall.NLMSG_ERROR:
				if len(m.Data) < 4 {
					continue
				}
				if e := -int32(binary.NativeEndian.Uint32(m.Data)); e != 0 {
					what := "error"
					if i := int(m.Header.Seq) - 1; i >= 0 && i < len(configs) {
						what = configs[i].what
					}
					return fmt.Errorf("nfnetlink_log: %s: %w", what, syscall.Errno(e))
				}
			case nfulnlMsgPacket:
				if p, e, ok := parseNBARLog(m.Data); ok {
					packet(p, &e)
				}
			}
		}
	}
}

// nbarKern writes labels and the maps of policy routing.
type nbarKern struct {
	nbarMaps
	s *nlSock
}

func (k *nbarKern) sock() (*nlSock, error) {
	if k.s == nil {
		s, err := newNLSockProto(netlinkNetfilter)
		if err != nil {
			return nil, err
		}
		k.s = s
	}
	return k.s, nil
}

func (k *nbarKern) close() {
	if k.s != nil {
		k.s.Close()
		k.s = nil
	}
}

func (k *nbarKern) setApp(c nbarConn, app int) (bool, error) {
	s, err := k.sock()
	if err != nil {
		return false, err
	}
	err = s.request(ctMsgNew, 0, encodeNBARLabel(c, nbarLabel(app, 0), nbarLabel(255, 0)))
	if errors.Is(err, syscall.ENOENT) {
		return true, err
	}
	return false, err
}

// forget takes the application away from the connections whose number no longer means what
// it did when it was written.
func (k *nbarKern) forget(stale func(int) bool) error {
	d, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return err
	}
	defer d.Close()
	for _, fam := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		msgs, err := d.dump(ctMsgGet, []byte{fam, 0, 0, 0})
		if err != nil {
			return err
		}
		for _, m := range msgs {
			l := flowLabels(m.Data)
			if len(l) < 16 || !stale(int(l[15])) && !stale(int(l[14])) {
				continue
			}
			e, err := parseCTEntry(m.Data)
			if err != nil {
				continue
			}
			err = d.request(ctMsgNew, 0, encodeNBARLabel(nbarConnOf(&e), nbarLabel(nbarUnknown, 0), nbarLabel(255, 255)))
			if err != nil && !errors.Is(err, syscall.ENOENT) {
				return err
			}
		}
	}
	return nil
}
