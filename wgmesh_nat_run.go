package main

// Sockets for the relay of an anchor (wgmesh_relay.go), and what connects the engine of a
// site (wgmesh_punch.go) with WireGuard devices and its raw socket (wgmesh_nat_linux.go).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// mnRelayServer has one socket per port and address. A datagram leaves from the port that
// means the sender at the receiver, and from the address its receiver has registered at.
type mnRelayServer struct {
	r     *mnRelay
	first uint16
	socks [2][]*net.UDPConn // IPv4, IPv6
	wg    sync.WaitGroup
	stop  context.CancelFunc
}

// startMNRelay listens on the ports of c at one address for each family (unspecified: all).
// lc sets what the underlay's VRF needs.
func startMNRelay(lc net.ListenConfig, c *mnRelayConf, addrs []netip.Addr) (*mnRelayServer, error) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &mnRelayServer{first: c.FirstPort, stop: cancel}
	s.r = newMNRelay(func(port uint16, to netip.AddrPort, b []byte) { s.send(port, to, b) })
	s.r.configure(c)
	for _, a := range addrs {
		fam, network := 0, "udp4"
		if a.Is6() {
			fam, network = 1, "udp6"
		}
		for i := range c.Ports {
			pc, err := lc.ListenPacket(ctx, network, netip.AddrPortFrom(a, c.FirstPort+uint16(i)).String())
			if err != nil {
				s.Close()
				return nil, fmt.Errorf("relay port %d: %w", int(c.FirstPort)+i, err)
			}
			u := pc.(*net.UDPConn)
			_ = u.SetReadBuffer(1 << 20) // less is slower, not wrong
			_ = u.SetWriteBuffer(1 << 20)
			s.socks[fam] = append(s.socks[fam], u)
		}
	}
	for _, socks := range s.socks {
		for i, u := range socks {
			s.wg.Add(1)
			go s.serve(c.FirstPort+uint16(i), u)
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				s.r.tick(now)
			}
		}
	}()
	return s, nil
}

func (s *mnRelayServer) send(port uint16, to netip.AddrPort, b []byte) {
	fam := 0
	if to.Addr().Is6() {
		fam = 1
	}
	if i := int(port) - int(s.first); i >= 0 && i < len(s.socks[fam]) {
		_, _ = s.socks[fam][i].WriteToUDPAddrPort(b, to) // lost, as on any path
	}
}

func (s *mnRelayServer) serve(port uint16, u *net.UDPConn) {
	defer s.wg.Done()
	buf := make([]byte, 65536)
	for {
		n, from, err := u.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue // an ICMP error for something sent before
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if out, to, ok := s.r.input(port, from, buf[:n], time.Now()); ok {
			s.send(out, to, buf[:n])
		}
	}
}

func (s *mnRelayServer) Close() {
	s.stop()
	for _, socks := range s.socks {
		for _, u := range socks {
			u.Close()
		}
	}
	s.wg.Wait()
}

// ---------------------------------------------------------------- site

// mnRaw sends and receives beside the kernel's WireGuard sockets, on their ports.
type mnRaw struct {
	send  func(port uint16, to netip.AddrPort, b []byte) error
	serve func(input func(port uint16, from netip.AddrPort, b []byte) bool) // until Close
	// hear names the key IDs of the messages that the socket takes (mnPunch.keyIDs).
	hear  func(ids []mnKeyID) error
	Close func()
}

// mnFilterIDs is how many key IDs the filter compares: old kernels limit its size. With more
// of them it does not look at them.
const mnFilterIDs = 1000

// mnFilter accepts our messages by the first 32 bits, the length and the first half of the key
// ID, in the kernel: nothing else that arrives for the router wakes the daemon, and strangers,
// who cannot know a key ID, cannot fill the socket's buffer. ids nil: any key ID. ip: the packet begins with its IPv4
// header. Offsets: the UDP length is at 4, the payload at 8.
func mnFilter(ip bool, ids []mnKeyID) [][4]uint32 {
	var f [][4]uint32
	ld, ldh := uint32(syscallBPFLdW), uint32(syscallBPFLdH)
	if ip {
		f = append(f, [4]uint32{0xb1, 0, 0, 0}) // ldxb 4*([0]&0xf)
		ld, ldh = 0x40, 0x48                    // [x+k]
	}
	f = append(f,
		[4]uint32{ldh, 0, 0, 4},
		[4]uint32{0x15, 1, 0, 8 + mnRelayLen},
		[4]uint32{0x15, 0, 4, 8 + mnPingLen},
		[4]uint32{ld, 0, 0, 8},
		[4]uint32{0x54, 0, 0, 0xfffffff0},
		[4]uint32{0x15, 1, 0, 'b'<<24 | 'w'<<16 | 'n'<<8 | 1<<4},
		[4]uint32{0x06, 0, 0, 0})
	if ids == nil || len(ids) > mnFilterIDs {
		return append(f, [4]uint32{0x06, 0, 0, 0xffff})
	}
	f = append(f, [4]uint32{ld, 0, 0, 12})
	for _, id := range ids {
		f = append(f, [4]uint32{0x15, 0, 1, binary.BigEndian.Uint32(id[:])}, [4]uint32{0x06, 0, 0, 0xffff})
	}
	return append(f, [4]uint32{0x06, 0, 0, 0})
}

const (
	syscallBPFLdW = 0x20 // ld [k]
	syscallBPFLdH = 0x28 // ldh [k]
)

// mnUDP makes a UDP datagram without an IP header.
func mnUDP(src netip.Addr, port uint16, to netip.AddrPort, b []byte) []byte {
	u := make([]byte, 8, 8+len(b))
	binary.BigEndian.PutUint16(u, port)
	binary.BigEndian.PutUint16(u[2:], to.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(b)))
	u = append(u, b...)
	pseudo := append(src.AsSlice(), to.Addr().AsSlice()...)
	pseudo = binary.BigEndian.AppendUint32(append(pseudo, 0, 0, 0, syscall.IPPROTO_UDP), uint32(len(u)))
	var sum uint32
	for _, x := range [][]byte{pseudo, u} {
		for i := 0; i+1 < len(x); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(x[i:]))
		}
		if len(x)%2 == 1 {
			sum += uint32(x[len(x)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	c := ^uint16(sum)
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], c)
	return u
}

// mnCalm slows the reading down while strangers send what looks like our messages: the rest
// is dropped by the kernel in a full socket buffer.
type mnCalm struct {
	bad int
	at  time.Time
}

func (c *mnCalm) pause(good bool, now time.Time) time.Duration {
	if now.Sub(c.at) > 100*time.Millisecond {
		c.bad, c.at = 0, now
	}
	if good {
		return 0
	}
	if c.bad++; c.bad >= 200 {
		c.bad = 0
		return 50 * time.Millisecond
	}
	return 0
}

// mnApply brings the peers of a WireGuard device in line with the engine. Its caller owns the
// device. The keepalive goes off and on again with a new endpoint: that makes WireGuard send
// at once, which starts the handshake or shows the other site the new path.
func mnApply(k wgDataplane, e *mnPunch, device string, pairs []mnPairConf, keepalive int, now time.Time) error {
	d, err := k.Device(device)
	if err != nil {
		return err
	}
	state := map[[32]byte]wgPeerState{}
	for _, p := range d.Peers {
		state[p.PublicKey] = p
		for _, c := range pairs {
			if c.Device == device && c.PeerKey == p.PublicKey {
				e.observe(c.key(), p, now)
			}
		}
	}
	want := e.endpoints(now)
	off := 0
	first, second := &wgDeviceChange{Name: device}, &wgDeviceChange{Name: device}
	for _, c := range pairs {
		st, ok := state[c.PeerKey]
		ep := want[c.key()].Addr
		if !ok || c.Device != device || !ep.IsValid() || netip.AddrPortFrom(st.Endpoint.Addr().Unmap(), st.Endpoint.Port()) == ep {
			continue
		}
		if want[c.key()].Wait && now.Sub(st.LastHandshake) > 150*time.Second {
			continue // no session: the other site starts it
		}
		first.Peers = append(first.Peers, wgPeerChange{PublicKey: c.PeerKey, UpdateOnly: true, Endpoint: ep, Keepalive: &off})
		second.Peers = append(second.Peers, wgPeerChange{PublicKey: c.PeerKey, UpdateOnly: true, Keepalive: &keepalive})
	}
	if len(first.Peers) == 0 {
		return nil
	}
	if err := k.Configure(first); err != nil {
		return err
	}
	return k.Configure(second)
}
