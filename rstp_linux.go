package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
)

// Linux side of the RSTP agent: sysfs for port lists, link state, port states and FDB
// flushes, and an AF_PACKET socket per port for BPDUs.

const bridgeSTPHelper = "/sbin/bridge-stp"

// The kernel runs this program with the bridge's name when a bridge's spanning tree is
// switched on, whatever stp_state asks for; exit status 0 means "user space handles it".
const (
	bridgeSTPOwner  = "# installed by bgprouter"
	bridgeSTPScript = "#!/bin/sh\n" + bridgeSTPOwner + ": it runs the spanning tree of its switch bridge itself\n" +
		"[ \"$1\" = " + switchBridge + " ]\n"
)

// setBridgeSTPHelper installs the program while bgprouter runs the spanning tree of the
// switch bridge, and removes it otherwise: with it there, the kernel would leave its own
// 802.1D ("spanning-tree mode stp", "bridge N protocol ieee") to nobody.
func setBridgeSTPHelper(path string, on bool) error {
	b, err := os.ReadFile(path)
	if on {
		if err == nil && string(b) == bridgeSTPScript {
			return nil
		}
		return os.WriteFile(path, []byte(bridgeSTPScript), 0o755)
	}
	if err == nil && strings.Contains(string(b), bridgeSTPOwner) {
		return os.Remove(path)
	}
	return nil
}

type linuxRSTPHost struct {
	bridge string
	nlMu   sync.Mutex
	nl     *nlSock
}

func newRealRSTPHost(bridge string) rstpHost { return &linuxRSTPHost{bridge: bridge} }

func sysRead(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func (h *linuxRSTPHost) BridgeMAC() ([6]byte, error) {
	s, err := sysRead("/sys/class/net/" + h.bridge + "/address")
	if err != nil {
		return [6]byte{}, err
	}
	return parseMAC6(s)
}

func (h *linuxRSTPHost) UserSTP() bool {
	s, _ := sysRead("/sys/class/net/" + h.bridge + "/bridge/stp_state")
	return s == "2"
}

func (h *linuxRSTPHost) Ports() ([]rstpPortInfo, error) {
	ents, err := os.ReadDir("/sys/class/net/" + h.bridge + "/brif")
	if err != nil {
		return nil, err
	}
	var out []rstpPortInfo
	for _, e := range ents {
		n := e.Name()
		p := rstpPortInfo{Name: n, Full: true}
		no, _ := sysRead("/sys/class/net/" + h.bridge + "/brif/" + n + "/port_no")
		p.State, _ = sysRead("/sys/class/net/" + n + "/brport/state")
		p.No = atoiDef(no)
		idx, _ := sysRead("/sys/class/net/" + n + "/ifindex")
		p.Index = atoiDef(idx)
		if mac, err := sysRead("/sys/class/net/" + n + "/address"); err == nil {
			p.MAC, _ = parseMAC6(mac)
		}
		car, _ := sysRead("/sys/class/net/" + n + "/carrier")
		op, _ := sysRead("/sys/class/net/" + n + "/operstate")
		p.Up = car == "1" && (op == "up" || op == "unknown")
		if s, err := sysRead("/sys/class/net/" + n + "/speed"); err == nil {
			if v := atoiDef(s); v > 0 {
				p.Speed = v
			}
		}
		if d, err := sysRead("/sys/class/net/" + n + "/duplex"); err == nil && d == "half" {
			p.Full = false // a shared medium: no rapid transitions
		}
		out = append(out, p)
	}
	return out, nil
}

func (h *linuxRSTPHost) SetState(port string, state int) error {
	err := h.request(rtmSetLinkSTP, 0, port, func(idx int) []byte { return portStateBody(idx, state) })
	if err == syscall.ENETDOWN {
		return nil // no carrier: the kernel already holds the port disabled
	}
	return err
}

func (h *linuxRSTPHost) Flush(port string) error {
	return os.WriteFile("/sys/class/net/"+port+"/brport/flush", []byte("1"), 0o644)
}

type rstpSock struct {
	sock *sockFD
	idx  int
	mac  [6]byte
}

const ethP8022 = 0x0004 // ETH_P_802_2: frames with an LLC header

func (h *linuxRSTPHost) Open(p rstpPortInfo) (rstpConn, error) {
	idx, err := ifaceIndex(p.Name)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(ethP8022)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(ethP8022), Ifindex: idx}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet bind: %w", err)
	}
	mreq := make([]byte, 16)
	binary.NativeEndian.PutUint32(mreq[0:], uint32(idx))
	binary.NativeEndian.PutUint16(mreq[4:], 0)
	binary.NativeEndian.PutUint16(mreq[6:], 6)
	copy(mreq[8:], bpduMulticast)
	const solPacket, packetAddMembership = 263, 1
	_ = syscall.SetsockoptString(fd, solPacket, packetAddMembership, string(mreq)) // best effort
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	return &rstpSock{sock: sock, idx: idx, mac: p.MAC}, nil
}

func (s *rstpSock) Send(bpdu []byte) error {
	var a [8]byte
	copy(a[:], bpduMulticast)
	return s.sock.sendto(EncodeBPDUFrame(s.mac, bpdu),
		&syscall.SockaddrLinklayer{Ifindex: s.idx, Halen: 6, Addr: a, Protocol: htons(ethP8022)})
}

func (s *rstpSock) Recv() ([]byte, error) {
	frame := make([]byte, 2048)
	for {
		n, from, err := s.sock.recvfrom(frame)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		bpdu, err := DecodeBPDUFrame(frame[:n])
		if err != nil {
			continue
		}
		return append([]byte(nil), bpdu...), nil
	}
}

func (s *rstpSock) Close() error { return s.sock.Close() }
