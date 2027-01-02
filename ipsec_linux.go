package main

// The kernel side of IPsec: SAs and policies over NETLINK_XFRM, the sockets that take
// ESP in UDP, and the guard routes (ipsec_status.go).

import (
	"bytes"
	"context"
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

type linuxXFRM struct {
	nl   *nlSock
	maps map[string][]byte // the policies of crypto maps in the kernel (xfrm_cmap.go)
}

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

// MoveSA makes the SA again: the kernel cannot change the addresses of one. In between a
// packet finds none and is dropped.
func (k *linuxXFRM) MoveSA(dst netip.Addr, spi uint32, to espSA) error {
	b, err := k.nl.query(xfrmGetSA, xfrmSAID(dst, spi))
	if err != nil {
		return err
	}
	defer clear(b)
	if to.carry, err = xfrmCarry(b, to.In); err != nil {
		return err
	}
	if err := k.nl.request(xfrmDelSA, 0, xfrmSAID(dst, spi)); err != nil {
		return err
	}
	return k.AddSA(to)
}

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

func (k *linuxXFRM) SetPolicies(p ipsecPolicies) error {
	if p.GRE {
		return k.grePolicies(p)
	}
	// what may come in before what may go out
	for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyFwd, xfrmPolicyOut} {
		for _, sel := range xfrmSelectors(p, dir) {
			if err := k.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, xfrmPolicy(p, dir, sel)); err != nil {
				return xfrmErr(err)
			}
		}
	}
	return nil
}

// grePolicies installs the protect policies of a peer of a GRE tunnel (xfrm_gre.go).
func (k *linuxXFRM) grePolicies(p ipsecPolicies) error {
	for _, key := range p.Keys {
		for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyOut} {
			if err := k.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, xfrmGREPolicy(p, dir, key)); err != nil {
				return xfrmErr(err)
			}
		}
	}
	return nil
}

func (k *linuxXFRM) delSelector(sel []byte, dir uint8) error {
	if err := k.nl.request(xfrmDelPolicy, 0, xfrmPolicySel(sel, dir)); err != nil && !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

// ipsecSetShield installs or removes a tunnel's block policies.
func ipsecSetShield(s ipsecShield, add bool) error {
	k, err := newLinuxXFRM()
	if err != nil {
		return err
	}
	defer k.Close()
	var errs []error
	for _, dir := range []uint8{xfrmPolicyIn, xfrmPolicyOut} {
		if add {
			errs = append(errs, xfrmErr(k.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, xfrmShieldPolicy(s, dir))))
		} else {
			errs = append(errs, k.delSelector(shieldSelector(s, dir), dir))
		}
	}
	return errors.Join(errs...)
}

func (k *linuxXFRM) DelPolicies(p ipsecPolicies) error {
	var errs []error
	if p.GRE {
		for _, key := range p.Keys {
			for _, dir := range []uint8{xfrmPolicyOut, xfrmPolicyIn} {
				errs = append(errs, k.delSelector(greDirSelector(p.Local, p.Host, key, p.Port, dir), dir))
			}
		}
		return errors.Join(errs...)
	}
	for _, dir := range []uint8{xfrmPolicyOut, xfrmPolicyFwd, xfrmPolicyIn} {
		for _, sel := range xfrmSelectors(p, dir) {
			if err := k.nl.request(xfrmDelPolicy, 0, xfrmPolicyID(p.IfID, dir, sel)); err != nil && !errors.Is(err, syscall.ENOENT) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// SetCryptoMaps has the kernel's policies of crypto maps be those of list.
func (k *linuxXFRM) SetCryptoMaps(list []cmapTable) error {
	want, order := cmapWanted(list, ifindexOf)
	if k.maps == nil {
		k.maps = map[string][]byte{}
	}
	for _, key := range order {
		if bytes.Equal(k.maps[key], want[key]) {
			continue
		}
		if err := k.nl.request(xfrmUpdPolicy, syscall.NLM_F_CREATE|syscall.NLM_F_REPLACE, want[key]); err != nil {
			return xfrmErr(err)
		}
		k.maps[key] = want[key]
	}
	for key := range k.maps {
		if want[key] == nil {
			if err := k.delSelector([]byte(key[1:]), key[0]); err != nil {
				return err
			}
			delete(k.maps, key)
		}
	}
	return nil
}

// ipsecAcquires calls f for every packet that waits for an SA, until ctx ends.
func ipsecAcquires(ctx context.Context, f func(reqid uint32, k cmapPkt)) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkXFRM)
	if err != nil {
		return fmt.Errorf("ipsec acquire: netlink socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: xfrmGroupAcquire}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("ipsec acquire: netlink bind: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	buf := make([]byte, 65536)
	for {
		n, from, err := s.recvfrom(buf)
		switch {
		case ctx.Err() != nil:
			return nil
		case errors.Is(err, syscall.ENOBUFS), errors.Is(err, syscall.EINTR):
			continue // the packets come again
		case err != nil:
			return fmt.Errorf("ipsec acquire: %w", err)
		}
		if sa, ok := from.(*syscall.SockaddrNetlink); !ok || sa.Pid != 0 {
			continue // only the kernel's
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if m.Header.Type != xfrmMsgAcquire {
				continue
			}
			if reqid, k, err := parseXfrmAcquire(m.Data); err == nil {
				f(reqid, k)
			}
		}
	}
}

// bypassIPsec keeps the packets of an IKE socket out of every policy.
func bypassIPsec(pc net.PacketConn, v6 bool) error {
	raw, err := pc.(*svcConn).UDPConn.SyscallConn()
	if err != nil {
		return err
	}
	family, level, opt := uint16(afINET), syscall.IPPROTO_IP, 17 // IP_XFRM_POLICY
	if v6 {
		family, level, opt = afINET6, syscall.IPPROTO_IPV6, 35 // IPV6_XFRM_POLICY
	}
	b := xfrmPolicyBody(xfrmSelector(family), xfrmPolicyOut, 0)
	var serr error
	if err := raw.Control(func(fd uintptr) { serr = syscall.SetsockoptString(int(fd), level, opt, string(b)) }); err != nil {
		return err
	}
	return serr
}

// cleanXFRM removes the SAs and policies an earlier run of the daemon left. Nobody
// else's are touched: ours have interface IDs, or reqids and priorities, with our top byte.
func cleanXFRM() (int, error) { return cleanXFRMBut(nil) }

// cleanXFRMBut leaves what a live upgrade handed over (ipsec_live.go).
func cleanXFRMBut(keep *xfrmKept) (int, error) {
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
		if err == nil && e.own() && !keep.sa(e.Dst, e.SPI) {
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
		del, ok := ownGREPolicy(m.Data)
		if !ok {
			if del, ok = ownCMapPolicy(m.Data); ok && keep != nil && keep.maps {
				continue
			}
		}
		if ok {
			if keep.policy(del) {
				continue
			}
			if err := k.nl.request(xfrmDelPolicy, 0, del); err != nil && !errors.Is(err, syscall.ENOENT) {
				return n, err
			}
			n++
			continue
		}
		id, dir, sel, err := parseXfrmPolicy(m.Data)
		if err == nil && isIPsecIfID(id) && !keep.policy(xfrmPolicyID(id, dir, sel)) {
			if err := k.nl.request(xfrmDelPolicy, 0, xfrmPolicyID(id, dir, sel)); err != nil && !errors.Is(err, syscall.ENOENT) {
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
	if err := bypassIPsec(pc, at.Addr().Is6()); err != nil {
		slog.Debug("ipsec: ike socket has no policy of its own", "err", err)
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
