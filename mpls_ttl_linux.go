package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// startTTLResponder answers labelled packets whose TTL runs out on the given
// interfaces. sent counts the replies. The returned function stops it.
func startTTLResponder(ifaces []string, fallback netip.Addr, lfib func(uint32) (lfibEntry, bool),
	vrfs map[uint32]string, sent *atomic.Uint64) (func(), error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, int(htons(mplsEtherType)))
	if err != nil {
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	// only packets whose top label TTL is 0 or 1 reach the daemon
	err = syscall.AttachLsf(fd, []syscall.SockFilter{
		*syscall.LsfStmt(syscall.BPF_LD|syscall.BPF_B|syscall.BPF_ABS, 3),
		*syscall.LsfJump(syscall.BPF_JMP|syscall.BPF_JGT|syscall.BPF_K, 1, 1, 0),
		*syscall.LsfStmt(syscall.BPF_RET|syscall.BPF_K, 0xffff),
		*syscall.LsfStmt(syscall.BPF_RET|syscall.BPF_K, 0),
	})
	if err == nil {
		err = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1})
	}
	if err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	r := &ttlResponder{fd: fd, fallback: fallback, lfib: lfib, vrfs: vrfs,
		limit: tokenBucket{rate: ttlReplyPerSec}, log: slog.Default().With("proto", "mpls")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer syscall.Close(fd)
		buf := make([]byte, 65536)
		for ctx.Err() == nil {
			n, from, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if !errors.Is(err, syscall.EAGAIN) && !errors.Is(err, syscall.EINTR) {
					// an interface going down is reported once on the socket
					r.log.Debug("ttl responder receive", "err", err)
					time.Sleep(100 * time.Millisecond)
				}
				continue
			}
			ll, ok := from.(*syscall.SockaddrLinklayer)
			if !ok || ll.Pkttype != syscall.PACKET_HOST {
				continue
			}
			ifc, err := net.InterfaceByIndex(ll.Ifindex)
			if err != nil || !slices.Contains(ifaces, ifc.Name) || !r.limit.take(time.Now()) {
				continue
			}
			if err := r.reply(ifc, buf[:n]); err != nil {
				r.log.Debug("ttl exceeded reply", "if", ifc.Name, "err", err)
				continue
			}
			sent.Add(1)
		}
	}()
	return func() { cancel(); <-done }, nil
}

type ttlResponder struct {
	fd       int
	fallback netip.Addr // source address when the interface has no IPv4
	lfib     func(uint32) (lfibEntry, bool)
	vrfs     map[uint32]string
	limit    tokenBucket
	id       uint16
	log      *slog.Logger
}

func (r *ttlResponder) reply(in *net.Interface, pkt []byte) error {
	stack, ip, ok := parseExpired(pkt)
	if !ok {
		return errors.New("not a packet to answer")
	}
	to, ok := routeTTLReply(stack, r.lfib, r.vrfs)
	if !ok {
		return errors.New("label not in the forwarding table")
	}
	r.id++
	p := buildTimeExceeded(r.source(in), stack, ip, r.id)
	if to.path == nil {
		return sendRawIPv4(p, to.vrf)
	}
	return r.sendNeighbor(to, p)
}

// source is the incoming interface's address: what traceroute shows for the hop.
func (r *ttlResponder) source(in *net.Interface) netip.Addr {
	as, _ := in.Addrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
			return p.Addr()
		}
	}
	return r.fallback
}

// sendNeighbor sends the reply to a next hop, labelled or not.
func (r *ttlResponder) sendNeighbor(to ttlRoute, ip []byte) error {
	out, err := net.InterfaceByIndex(to.path.Ifindex)
	if err != nil {
		return err
	}
	sa := &syscall.SockaddrLinklayer{Ifindex: out.Index, Protocol: htons(0x0800)}
	if len(to.labels) > 0 {
		sa.Protocol = htons(mplsEtherType)
	}
	if len(out.HardwareAddr) == 6 && out.Flags&net.FlagPointToPoint == 0 {
		mac, ok := arpLookup(to.path.NextHop, out.Name)
		if !ok {
			return fmt.Errorf("no ARP entry for %s on %s", to.path.NextHop, out.Name)
		}
		sa.Halen = 6
		copy(sa.Addr[:], mac)
	}
	return syscall.Sendto(r.fd, append(slices.Clone(to.labels), ip...), 0, sa)
}

// arpLookup reads a neighbor's MAC address from the ARP table.
func arpLookup(ip netip.Addr, iface string) (net.HardwareAddr, bool) {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 6 && fs[0] == ip.String() && fs[5] == iface {
			if hw, err := net.ParseMAC(fs[3]); err == nil && len(hw) == 6 {
				return hw, true
			}
		}
	}
	return nil, false
}

// sendRawIPv4 lets the kernel route a finished IPv4 packet, in a VRF if named.
func sendRawIPv4(p []byte, vrf string) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.IPPROTO_RAW)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if vrf != "" {
		if err := syscall.BindToDevice(fd, vrf); err != nil {
			return err
		}
	}
	return syscall.Sendto(fd, p, 0, &syscall.SockaddrInet4{Addr: [4]byte(p[16:20])})
}
