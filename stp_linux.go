package main

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"syscall"
	"unsafe"
)

// Linux side of trees per VLAN: VLAN states over rtnetlink, the socket for SSTP BPDUs and
// the change of a bridge between the kernel's spanning tree, ours and none.

// request sends an rtnetlink request about a port, over a socket opened on first use.
func (h *linuxRSTPHost) request(typ, flags uint16, port string, body func(ifindex int) []byte) error {
	idx, err := ifaceIndex(port)
	if err != nil {
		return err
	}
	nl, err := h.sock()
	if err != nil {
		return err
	}
	return nl.request(typ, flags, body(idx))
}

func (h *linuxRSTPHost) sock() (*nlSock, error) {
	h.nlMu.Lock()
	defer h.nlMu.Unlock()
	if h.nl == nil {
		nl, err := newNLSock()
		if err != nil {
			return nil, err
		}
		h.nl = nl
	}
	return h.nl, nil
}

func (h *linuxRSTPHost) Close() {
	h.nlMu.Lock()
	defer h.nlMu.Unlock()
	if h.nl != nil {
		h.nl.Close()
		h.nl = nil
	}
}

func (h *linuxRSTPHost) PortVLANs() (map[string][]vlanState, error) {
	ents, err := os.ReadDir("/sys/class/net/" + h.bridge + "/brif")
	if err != nil {
		return nil, err
	}
	name := map[int]string{}
	for _, e := range ents {
		s, _ := sysRead("/sys/class/net/" + e.Name() + "/ifindex")
		name[atoiDef(s)] = e.Name()
	}
	nl, err := h.sock()
	if err != nil {
		return nil, err
	}
	msgs, err := nl.dump(rtmGetVLAN, vlanDumpBody(0))
	if err != nil {
		return nil, err
	}
	out := map[string][]vlanState{}
	for _, m := range msgs {
		if m.Header.Type != rtmNewVLAN {
			continue
		}
		if idx, l := parseVLANStates(m.Data); name[idx] != "" {
			out[name[idx]] = append(out[name[idx]], l...)
		}
	}
	return out, nil
}

func (h *linuxRSTPHost) SetVLANState(port string, s vlanState) error {
	set := func(s vlanState) error {
		return h.request(rtmNewVLAN, 0, port, func(idx int) []byte { return vlanStateBody(idx, s) })
	}
	err := set(s)
	if err != syscall.ENOENT || s.From == s.To {
		if err == syscall.ENOENT {
			return nil // the VLAN has just left the port
		}
		return err
	}
	for v := s.From; v <= s.To; v++ { // some of them have
		if err := set(vlanState{v, v, s.State}); err != nil && err != syscall.ENOENT {
			return err
		}
	}
	return nil
}

func (h *linuxRSTPHost) FlushVLANs(port string, vlans []int) error {
	if len(vlans) > 16 {
		return h.Flush(port)
	}
	for _, v := range vlans {
		if err := h.request(rtmDelNeighSTP, nlmFBulk, port, func(idx int) []byte { return fdbFlushBody(idx, v) }); err != nil {
			return h.Flush(port) // a kernel without bulk removal
		}
	}
	return nil
}

func (h *linuxRSTPHost) DropSSTP(on bool) error { return nftRun(sstpDropScript(on)) }

// ---------------------------------------------------------------- SSTP frames

type sstpSock struct {
	sock *sockFD
	idx  int
	mac  [6]byte
}

// OpenSSTP reads and sends SSTP frames of a port. The bridge takes the port's frames, so
// only a socket for every protocol sees them; the filter lets the SSTP group through.
func (h *linuxRSTPHost) OpenSSTP(p rstpPortInfo) (sstpConn, error) {
	idx, err := ifaceIndex(p.Name)
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	fail := func(what string, err error) (sstpConn, error) {
		syscall.Close(fd)
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	filter := make([]syscall.SockFilter, len(sstpFilterProg))
	for i, x := range sstpFilterProg {
		filter[i] = syscall.SockFilter{Code: uint16(x[0]), Jt: uint8(x[1]), Jf: uint8(x[2]), K: x[3]}
	}
	prog := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, e := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ATTACH_FILTER,
		uintptr(unsafe.Pointer(&prog)), unsafe.Sizeof(prog), 0); e != 0 {
		return fail("packet socket filter", e)
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_PACKET, packetAuxdata, 1); err != nil {
		return fail("PACKET_AUXDATA", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: idx}); err != nil {
		return fail("packet bind", err)
	}
	mreq := make([]byte, 16)
	binary.NativeEndian.PutUint32(mreq[0:], uint32(idx))
	binary.NativeEndian.PutUint16(mreq[6:], 6)
	copy(mreq[8:], sstpMulticast)
	_ = syscall.SetsockoptString(fd, syscall.SOL_PACKET, syscall.PACKET_ADD_MEMBERSHIP, string(mreq)) // bridge ports are promiscuous anyway
	sock, err := newSockFD(fd)
	if err != nil {
		return nil, err
	}
	sock.onPort(p.Name)
	return &sstpSock{sock: sock, idx: idx, mac: p.MAC}, nil
}

func (s *sstpSock) Send(tag, vlan int, bpdu []byte) error {
	var a [8]byte
	copy(a[:], sstpMulticast)
	proto := uint16(ethP8022)
	if tag != 0 {
		proto = syscall.ETH_P_8021Q
	}
	return s.sock.sendto(encodeSSTP(s.mac, tag, vlan, bpdu),
		&syscall.SockaddrLinklayer{Ifindex: s.idx, Halen: 6, Addr: a, Protocol: htons(proto)})
}

func (s *sstpSock) Recv() (tag, vlan int, bpdu []byte, err error) {
	buf, oob := make([]byte, 2048), make([]byte, 128)
	for {
		var n, oobn int
		var from syscall.Sockaddr
		err := s.sock.read(func(fd int) (e error) {
			n, oobn, _, from, e = syscall.Recvmsg(fd, buf, oob, 0)
			return e
		})
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return 0, 0, nil, err
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); !ok || ll.Pkttype == syscall.PACKET_OUTGOING {
			continue
		}
		if s.sock.port != "" && portRefuses(s.sock.port, oob[:oobn]) {
			continue
		}
		bpdu, tag, vlan, err := decodeSSTP(buf[:n])
		if err != nil {
			continue
		}
		msgs, _ := syscall.ParseSocketControlMessage(oob[:oobn])
		for _, m := range msgs {
			// struct tpacket_auxdata, as in languard_linux.go: the kernel took the tag off
			if m.Header.Level == syscall.SOL_PACKET && m.Header.Type == packetAuxdata && len(m.Data) >= 18 &&
				binary.NativeEndian.Uint32(m.Data)&(1<<4) != 0 {
				tag = int(binary.NativeEndian.Uint16(m.Data[16:]) & 0xfff)
			}
		}
		return tag, vlan, bpdu, nil
	}
}

func (s *sstpSock) Close() error { return s.sock.Close() }

// ---------------------------------------------------------------- changing the mode

// stpRefusedFile remembers, across restarts of the daemon, that this kernel does not hand
// the spanning tree to user space (a container), so that it is not asked again and again:
// asking restarts the kernel's own spanning tree.
const stpRefusedFile = "/run/bgprouter/user-stp-refused"

// stpBeforeL2 prepares the switch bridge for a mode without states per VLAN: they are all
// forwarding again before the kernel or an engine with one tree takes over, and the ports
// block meanwhile.
func stpBeforeL2(cfg *Config) {
	if err := setBridgeSTPHelper(bridgeSTPHelper, cfg.L2.engineSTP()); err != nil {
		slog.Warn("spanning tree: cannot write the bridge-stp helper", "proto", "stp", "err", err)
	}
	if cfg.L2 == nil || cfg.L2.perVLANSTP() {
		return
	}
	h := &linuxRSTPHost{bridge: switchBridge}
	defer h.Close()
	have, err := h.PortVLANs()
	if err != nil {
		return // no switch bridge yet, or a kernel without VLAN states
	}
	for port, l := range have {
		held := false
		for _, s := range l {
			if s.State < 0 || s.State == kForwarding {
				continue
			}
			if !held {
				_ = h.SetState(port, kBlocking)
				held = true
			}
			if err := h.SetVLANState(port, vlanState{s.From, s.To, kForwarding}); err != nil {
				slog.Warn("spanning tree: a VLAN of a port may stay blocked", "proto", "stp", "port", port, "vlan", s.From, "err", err)
			}
		}
	}
}

// stpAfterL2 releases ports that a spanning tree of ours left blocking when there is none
// any more: without one the kernel does not look at them again until their link changes.
func stpAfterL2(cfg *Config) {
	h := &linuxRSTPHost{bridge: switchBridge}
	defer h.Close()
	state, err := sysRead("/sys/class/net/" + switchBridge + "/bridge/stp_state")
	if err != nil {
		return
	}
	switch {
	case cfg.L2.engineSTP() && state != "2":
		_ = os.MkdirAll("/run/bgprouter", 0o755)
		_ = os.WriteFile(stpRefusedFile, nil, 0o644)
	case state == "0":
		ports, _ := h.Ports()
		for _, p := range ports {
			if p.Up && p.State != "3" {
				_ = h.SetState(p.Name, kForwarding)
			}
		}
	}
}

func stpUserRefused() bool {
	_, err := os.Stat(stpRefusedFile)
	return err == nil
}
