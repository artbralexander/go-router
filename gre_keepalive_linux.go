//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// kernelTunnelOps is the monitor's kernel side (gre_keepalive.go).
type kernelTunnelOps struct{}

func (kernelTunnelOps) setUp(name string, up bool) error {
	state := "down"
	if up {
		state = "up"
	}
	return greLink(execRunner, "set", "dev", name, state)
}

func (kernelTunnelOps) setRemote(name, kind, remote string) error {
	return greLink(execRunner, "set", "dev", name, "type", kind, "remote", remote)
}

func (kernelTunnelOps) resolve(host string, v6 bool) (netip.Addr, error) {
	return resolveTunnelHost(host, v6)
}

// resolveTunnelHost asks the system resolver (the router's name servers, or its own
// DNS forwarder) for the first address of the tunnel's transport family.
func resolveTunnelHost(host string, v6 bool) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	network := "ip4"
	if v6 {
		network = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range addrs {
		if a = a.Unmap(); a.Is6() == v6 {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("%s has no %s address", host, network)
}

// rawKA sends on an IPPROTO_RAW socket (we write the IPv4 header) and reads every GRE
// packet from a raw GRE socket; both are bound to the transport VRF, if any.
type rawKA struct{ tx, rx *sockFD }

func (kernelTunnelOps) openKeepalive(vrf string) (kaConn, error) {
	open := func(proto int) (*sockFD, error) {
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, proto)
		if err != nil {
			return nil, err
		}
		if vrf != "" {
			if err := syscall.BindToDevice(fd, vrf); err != nil {
				syscall.Close(fd)
				return nil, fmt.Errorf("bind to vrf %s: %w", vrf, err)
			}
		}
		return newSockFD(fd)
	}
	tx, err := open(syscall.IPPROTO_RAW)
	if err != nil {
		return nil, err
	}
	rx, err := open(syscall.IPPROTO_GRE)
	if err != nil {
		tx.Close()
		return nil, err
	}
	return &rawKA{tx, rx}, nil
}

func (k *rawKA) send(pkt []byte, to netip.Addr) error {
	return k.tx.sendto(pkt, &syscall.SockaddrInet4{Addr: to.As4()})
}

func (k *rawKA) recv(buf []byte) (int, error) {
	n, _, err := k.rx.recvfrom(buf)
	return n, err
}

func (k *rawKA) Close() error {
	k.tx.Close()
	return k.rx.Close()
}
