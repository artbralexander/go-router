package main

// The kernel side of IPsec: SAs and policies over NETLINK_XFRM, the sockets that take
// ESP in UDP, and the guard routes (ipsec_status.go).

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"syscall"
)

const (
	netlinkXFRM   = 6
	solUDP        = 17
	udpEncapOpt   = 100
	xfrmModuleDir = "/sys/module/xfrm_user"
)

type linuxXFRM struct{ nl *nlSock }

func newLinuxXFRM() (*linuxXFRM, error) {
	nl, err := newNLSockProto(netlinkXFRM)
	if err != nil {
		return nil, fmt.Errorf("the kernel has no IPsec (CONFIG_XFRM_USER): %w", err)
	}
	return &linuxXFRM{nl: nl}, nil
}

func (k *linuxXFRM) log() *slog.Logger { return slog.With("proto", "ipsec") }

func (k *linuxXFRM) Close() { _ = k.nl.Close() }

func (k *linuxXFRM) sa(typ, flags uint16, s espSA) error {
	b, err := xfrmSA(s)
	if err != nil {
		return err
	}
	defer clear(b) // the keys
	err = xfrmErr(k.nl.request(typ, flags, b))
	k.log().Debug("ipsec sa to the kernel", "if", s.Tunnel, "in", s.In, "src", s.Src.String(), "dst", s.Dst.String(), "spi", fmt.Sprintf("%08X", s.SPI),
		"suite", s.Suite.String(), "udp", s.Encap, "update", typ == xfrmUpdSA, "err", err)
	return err
}

// xfrmErr explains the two errors that are about the kernel, not about the SA.
func xfrmErr(err error) error {
	switch {
	case errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EPROTONOSUPPORT):
		return fmt.Errorf("%w (the kernel lacks ESP or one of the algorithms: INET_ESP, INET6_ESP, CRYPTO_GCM, CRYPTO_CBC, CRYPTO_AUTHENC)", err)
	}
	return err
}

func (k *linuxXFRM) AddSA(s espSA) error {
	return k.sa(xfrmNewSA, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, s)
}
func (k *linuxXFRM) UpdateSA(s espSA) error { return k.sa(xfrmUpdSA, 0, s) }

func (k *linuxXFRM) DelSA(dst netip.Addr, spi uint32) error {
	err := k.nl.request(xfrmDelSA, 0, xfrmSAID(dst, spi))
	k.log().Debug("ipsec sa removed from the kernel", "dst", dst.String(), "spi", fmt.Sprintf("%08X", spi), "err", err)
	if errors.Is(err, syscall.ESRCH) {
		return nil // expired
	}
	return err
}

func (k *linuxXFRM) Usage(dst netip.Addr, spi uint32) (espUsage, error) {
	b, err := k.nl.query(xfrmGetSA, xfrmSAID(dst, spi))
	if err != nil {
		return espUsage{}, err
	}
	defer clear(b)
	e, err := parseXfrmSA(b)
	return e.Use, err
}

func xfrmFamilies(p ipsecPolicies) []uint16 {
	var out []uint16
	if p.V4 {
		out = append(out, afINET)
	}
	if p.V6 {
		out = append(out, afINET6)
	}
	return out
}

func (k *linuxXFRM) SetPolicies(p ipsecPolicies) error {
	for _, f := range xfrmFamilies(p) {
		// what may come in before what may go out
		for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyFwd, xfrmPolicyOut} {
			if err := k.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, xfrmPolicy(p, dir, f)); err != nil {
				return xfrmErr(err)
			}
		}
	}
	return nil
}

func (k *linuxXFRM) DelPolicies(p ipsecPolicies) error {
	var errs []error
	for _, f := range xfrmFamilies(p) {
		for _, dir := range []uint8{xfrmPolicyOut, xfrmPolicyFwd, xfrmPolicyIn} {
			if err := k.nl.request(xfrmDelPolicy, 0, xfrmPolicyID(p.IfID, dir, f)); err != nil && !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// cleanXFRM removes the SAs and policies an earlier run of the daemon left. Nobody
// else's are touched: ours have interface IDs with our top byte.
func cleanXFRM() (int, error) {
	k, err := newLinuxXFRM()
	if err != nil {
		return 0, err
	}
	defer k.Close()
	n := 0
	msgs, err := k.nl.dump(xfrmGetSA, nil)
	if err != nil {
		return 0, err
	}
	for _, m := range msgs {
		e, err := parseXfrmSA(m.Data)
		clear(m.Data)
		if err == nil && isIPsecIfID(e.IfID) {
			if err := k.DelSA(e.Dst, e.SPI); err != nil {
				return n, err
			}
			n++
		}
	}
	if msgs, err = k.nl.dump(xfrmGetPolicy, nil); err != nil {
		return n, err
	}
	for _, m := range msgs {
		id, dir, family, err := parseXfrmPolicy(m.Data)
		if err == nil && isIPsecIfID(id) {
			if err := k.nl.request(xfrmDelPolicy, 0, xfrmPolicyID(id, dir, family)); err != nil && !errors.Is(err, syscall.ENOENT) {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// xfrmInUse says whether IPsec was ever used since boot: asking the kernel for SAs would
// load its modules on every router otherwise.
func xfrmInUse() bool {
	_, err := os.Stat(xfrmModuleDir)
	return err == nil
}

// newIPsecKernel is the ESP dataplane of a running router.
func newIPsecKernel() (ipsecKernel, func(), error) {
	k, err := newLinuxXFRM()
	if err != nil {
		return nil, nil, err
	}
	return k, k.Close, nil
}

// listenIPsec opens one of the IKE sockets. With encap the kernel takes ESP out of the
// UDP datagrams that arrive and leaves us those with the non-ESP marker.
func listenIPsec(at netip.AddrPort, dev string, encap bool) (net.PacketConn, error) {
	pc, err := listenSvcUDP(at, dev, false)
	if err != nil {
		return nil, err
	}
	if !encap {
		return pc, nil
	}
	raw, err := pc.(*svcConn).UDPConn.SyscallConn()
	if err == nil {
		var serr error
		if err = raw.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), solUDP, udpEncapOpt, udpEncapESPinUDP) }); err == nil {
			err = serr
		}
	}
	if err != nil {
		pc.Close()
		return nil, fmt.Errorf("ESP in UDP: %w", err)
	}
	return pc, nil
}

// ipsecGuardRoutes finds what is routed through the interfaces now.
func ipsecGuardRoutes(via map[int]bool) ([]ipsecGuard, error) {
	return ipsecRoutes(func(guard bool, out []int) bool {
		for _, i := range out {
			if via[i] {
				return true
			}
		}
		return false
	})
}

// ipsecGuardsLeft lists the guards in the kernel.
func ipsecGuardsLeft() ([]ipsecGuard, error) {
	return ipsecRoutes(func(guard bool, _ []int) bool { return guard })
}

func ipsecRoutes(want func(guard bool, via []int) bool) ([]ipsecGuard, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	msgs, err := nl.dump(syscall.RTM_GETROUTE, make([]byte, 12))
	if err != nil {
		return nil, err
	}
	var out []ipsecGuard
	seen := map[ipsecGuard]bool{}
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if g, guard, via, ok := ipsecRouteVia(m.Data); ok && want(guard, via) && !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return out, nil
}

// ipsecSetGuards adds or removes guard routes.
func ipsecSetGuards(list []ipsecGuard, add bool) error {
	if len(list) == 0 {
		return nil
	}
	nl, err := newNLSock()
	if err != nil {
		return err
	}
	defer nl.Close()
	var errs []error
	for _, g := range list {
		if add {
			err = nl.request(syscall.RTM_NEWROUTE, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, ipsecGuardMsg(g))
		} else if err = nl.request(syscall.RTM_DELROUTE, 0, ipsecGuardMsg(g)); errors.Is(err, syscall.ESRCH) || errors.Is(err, syscall.ENOENT) {
			err = nil
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s in table %d: %w", g.Prefix, g.Table, err))
		}
	}
	return errors.Join(errs...)
}
