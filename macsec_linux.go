package main

// The kernel side of MACsec: the pair and the MACsec device of a port over rtnetlink, the
// secure channels and keys over the generic netlink family "macsec", and the EAPOL
// sockets, which are those of port access control (dot1x_linux.go).

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

const macsecPairMTU = maxLinkMTU + 100

type macsecKernel struct {
	rt, gen *nlSock
	family  uint16
	out     *sockFD
	macs    sync.Map // port -> [6]byte: sending does not ask the kernel
}

func openMACsecBackend() (macsecBackend, error) {
	k := &macsecKernel{}
	var err error
	if k.rt, err = newNLSock(); err != nil {
		return nil, err
	}
	if k.gen, err = newNLSockProto(syscall.NETLINK_GENERIC); err != nil {
		k.rt.Close()
		return nil, err
	}
	if k.family, err = k.findFamily(); err != nil {
		k.Close()
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 0)
	if err == nil {
		k.out, err = newSockFD(fd)
	}
	if err != nil {
		k.Close()
		return nil, fmt.Errorf("packet socket: %w", err)
	}
	return k, nil
}

// findFamily asks for the generic netlink family. It is there once the kernel's module is
// loaded, which making a device of the kind does, as for every "ip link add".
func (k *macsecKernel) findFamily() (uint16, error) {
	ask := func() (uint16, error) {
		b, err := k.gen.query(genlIDCtrl, genlGetFamilyBody(macsecGenlName))
		if err != nil {
			return 0, err
		}
		return genlFamilyID(b)
	}
	id, err := ask()
	if errors.Is(err, syscall.ENOENT) {
		lo, lerr := net.InterfaceByName("lo") // refused on a loopback, but the kind is looked up first
		if lerr == nil {
			_ = k.rt.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, macsecLinkBody("ms-probe", lo.Index, macsecSCI{2}, macsecGCM128, true, 0))
		}
		id, err = ask()
	}
	if errors.Is(err, syscall.ENOENT) {
		return 0, errors.New("the kernel has no MACsec (CONFIG_MACSEC)")
	}
	return id, err
}

func (k *macsecKernel) Close() {
	k.rt.Close()
	k.gen.Close()
	if k.out != nil {
		_ = k.out.Close()
	}
}

func (k *macsecKernel) Link(port string) dot1xLink {
	l := (&dot1xKernel{}).Link(port)
	k.macs.Store(port, l.MAC)
	return l
}

func (k *macsecKernel) del(name string) error {
	i := sysfsIfindex(name)
	if i == 0 {
		return nil
	}
	if !ownedDevice(name, macsecAlias) {
		return fmt.Errorf("an interface %s exists and is not managed by the router", name)
	}
	err := k.rt.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i, 0, 0))
	if errors.Is(err, syscall.ENODEV) {
		err = nil
	}
	return err
}

func (k *macsecKernel) Setup(n macsecNames) error {
	for _, d := range []string{n.Crypt, n.Outer, n.Inner} {
		if err := k.del(d); err != nil {
			return err
		}
	}
	if err := l2nlVethAdd(k.rt, n.Outer, n.Inner, macsecPairMTU); err != nil {
		return fmt.Errorf("create %s: %w", n.Outer, err)
	}
	for _, d := range []string{n.Outer, n.Inner} {
		if err := k.own(d); err != nil {
			return err
		}
	}
	return nil
}

// own marks a new device, keeps IPv6 off it and brings it up.
func (k *macsecKernel) own(name string) error {
	i, err := ifIndex(name)
	if err != nil {
		return err
	}
	if err := k.rt.request(syscall.RTM_NEWLINK, 0, linkAliasBody(i, macsecAlias)); err != nil {
		return fmt.Errorf("mark %s: %w", name, err)
	}
	l2NoIPv6(k.rt, i)
	if err := l2nlSetUp(k.rt, i, true); err != nil {
		return fmt.Errorf("%s up: %w", name, err)
	}
	return nil
}

func (k *macsecKernel) Remove(n macsecNames) {
	_ = k.del(n.Crypt)
	_ = k.del(n.Outer) // and its other end
}

func (k *macsecKernel) Clean() { macsecClean(k.rt) }

func macsecClean(nl *nlSock) {
	ifs, err := net.Interfaces()
	if err != nil {
		return
	}
	var names, outer []string
	for _, i := range ifs {
		names = append(names, i.Name)
	}
	defer func() {
		k := newMACsecIP()
		for _, o := range outer {
			staleIPMTU(o, names, k)
		}
	}()
	for _, i := range ifs {
		if ownedDevice(i.Name, macsecAlias) {
			if strings.HasPrefix(i.Name, "mo-") {
				outer = append(outer, i.Name)
			}
			_ = nl.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i.Index, 0, 0))
		}
	}
}

// macsecCleanupStale removes the devices of an earlier run from a router without MACsec;
// its programs are swept with the other classifiers (tcCleanupStale).
func macsecCleanupStale() {
	if nl, err := newNLSock(); err == nil {
		defer nl.Close()
		macsecClean(nl)
	}
}

func (k *macsecKernel) Listen(port string, fn func(dst, src [6]byte, pdu []byte)) (io.Closer, error) {
	return eapolListen(port, fn)
}

func (k *macsecKernel) Send(port string, pdu []byte) error {
	mac, ok := k.macs.Load(port)
	if !ok {
		mac = k.Link(port).MAC
	}
	return eapolSend(k.out, port, mac.([6]byte), paeGroup, pdu)
}

func (k *macsecKernel) SecY(n macsecNames, sci macsecSCI, window int) macsecDev {
	return &macsecKernelDev{k: k, n: n, sci: sci, window: window}
}

// macsecKernelDev is the MACsec device of one port.
type macsecKernelDev struct {
	k       *macsecKernel
	n       macsecNames
	sci     macsecSCI
	window  int
	suite   uint64
	encrypt bool
	idx     atomic.Int32 // State is asked without the runtime's lock
}

func (d *macsecKernelDev) index() int { return int(d.idx.Load()) }

func (d *macsecKernelDev) Suite(suite uint64, encrypt bool) error {
	if d.index() != 0 && d.suite == suite && d.encrypt == encrypt && sysfsIfindex(d.n.Crypt) == d.index() {
		return nil
	}
	d.idx.Store(0)
	if err := d.k.del(d.n.Crypt); err != nil {
		return err
	}
	inner, err := ifIndex(d.n.Inner)
	if err != nil {
		return err
	}
	if err := d.k.rt.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL,
		macsecLinkBody(d.n.Crypt, inner, d.sci, suite, encrypt, d.window)); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) {
			return errors.New("the kernel has no MACsec (CONFIG_MACSEC)")
		}
		return fmt.Errorf("create %s: %w", d.n.Crypt, err)
	}
	if err := d.k.own(d.n.Crypt); err != nil {
		return err
	}
	idx, err := ifIndex(d.n.Crypt)
	d.idx.Store(int32(idx))
	d.suite, d.encrypt = suite, encrypt
	return err
}

func (d *macsecKernelDev) SetWindow(n int) error {
	if n == d.window {
		return nil
	}
	if d.index() != 0 {
		if err := d.k.rt.request(syscall.RTM_NEWLINK, 0, macsecWindowBody(d.index(), n)); err != nil {
			return err
		}
	}
	d.window = n
	return nil
}

func (d *macsecKernelDev) cmd(body []byte) error { return d.k.gen.request(d.k.family, 0, body) }

func (d *macsecKernelDev) AddPeer(sci macsecSCI) error {
	return d.cmd(macsecSCBody(macsecCmdAddRXSC, d.index(), sci))
}
func (d *macsecKernelDev) DelPeer(sci macsecSCI) error {
	return d.cmd(macsecSCBody(macsecCmdDelRXSC, d.index(), sci))
}

var macsecOn, macsecOff = true, false

func (d *macsecKernelDev) AddRx(sci macsecSCI, an byte, ki mkaKI, sak []byte) error {
	return d.cmd(macsecSABody(macsecCmdAddRXSA, d.index(), &sci, macsecSA{an: an, active: &macsecOn, pn: 1, key: sak, ki: ki}))
}

// DelRx and DelTx: the kernel deletes only what is not active.
func (d *macsecKernelDev) DelRx(sci macsecSCI, an byte) error {
	_ = d.cmd(macsecSABody(macsecCmdUpdRXSA, d.index(), &sci, macsecSA{an: an, active: &macsecOff}))
	return d.cmd(macsecSABody(macsecCmdDelRXSA, d.index(), &sci, macsecSA{an: an}))
}

func (d *macsecKernelDev) AddTx(an byte, ki mkaKI, sak []byte) error {
	return d.cmd(macsecSABody(macsecCmdAddTXSA, d.index(), nil, macsecSA{an: an, active: &macsecOn, pn: 1, key: sak, ki: ki}))
}

func (d *macsecKernelDev) UseTx(an byte) error {
	return d.k.rt.request(syscall.RTM_NEWLINK, 0, macsecUseSABody(d.index(), an))
}

func (d *macsecKernelDev) DelTx(an byte) error {
	_ = d.cmd(macsecSABody(macsecCmdUpdTXSA, d.index(), nil, macsecSA{an: an, active: &macsecOff}))
	return d.cmd(macsecSABody(macsecCmdDelTXSA, d.index(), nil, macsecSA{an: an}))
}

func (d *macsecKernelDev) Open(bool) error { return nil }

func (d *macsecKernelDev) State() (macsecDevState, bool) {
	if d.index() == 0 {
		return macsecDevState{}, false
	}
	msgs, err := d.k.gen.dump(d.k.family, genlHeader(macsecCmdGetTXSC, macsecGenlVer))
	if err != nil {
		return macsecDevState{}, false
	}
	var bodies [][]byte
	for _, m := range msgs {
		bodies = append(bodies, m.Data)
	}
	st, ok, err := macsecParseDump(bodies, d.index())
	return st, ok && err == nil
}

func (d *macsecKernelDev) PN(an byte) (uint64, error) {
	st, ok := d.State()
	if !ok {
		return 0, errors.New("no such device")
	}
	return st.pn(an), nil
}
