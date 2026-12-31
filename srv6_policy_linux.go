package main

// The kernel side of SRv6 policies (srv6_policy.go, srv6_policy_bpf.go).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	srv6PolAlias     = "bgprouter:srv6-policy"
	srv6TunsrcSaved  = "/run/bgprouter/srv6-tunsrc"
	srv6PolClassName = "srv6-policy"
)

type srv6PolicyKernel struct {
	pol, stats, prog int
	attached         int // the device's index
	mtu              int
}

func openSRv6PolicyDP() (srv6PolicyDP, error) {
	k := &srv6PolicyKernel{pol: -1, stats: -1, prog: -1}
	var err error
	if k.pol, err = bpfMapNew(bpfMapHash, 4, srv6PolValue, srv6PolEntries); err == nil {
		k.stats, err = bpfMapNew(bpfMapHash, 4, srv6PolStats, srv6PolEntries)
	}
	if err == nil {
		var code []byte
		if code, err = srv6PolProgram(k.pol, k.stats).assemble(); err == nil {
			k.prog, err = bpfProgNew(bpfProgSchedCl, code, "srv6_policy")
		}
	}
	if err != nil {
		_ = k.Close()
		return nil, err
	}
	return k, nil
}

// Close lets go of the descriptors. The filter on the device keeps the program and the
// maps, so packets go on using the policies until the device goes or the next process
// puts its own there.
func (k *srv6PolicyKernel) Close() error {
	for _, fd := range []int{k.pol, k.stats, k.prog} {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
	return nil
}

func srv6PolOwn() (bool, error) {
	b, err := os.ReadFile("/sys/class/net/" + srv6PolicyDevice + "/ifalias")
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err == nil && strings.TrimSpace(string(b)) != srv6PolAlias {
		err = fmt.Errorf("there is another device with the name %s", srv6PolicyDevice)
	}
	return err == nil, err
}

// srv6PolicyLeft is the device an earlier process left, or nil.
func srv6PolicyLeft() srv6PolicyDP {
	if have, err := srv6PolOwn(); !have || err != nil {
		return nil
	}
	return &srv6PolicyKernel{pol: -1, stats: -1, prog: -1}
}

func (k *srv6PolicyKernel) Device(mtu int) (int, error) {
	have, err := srv6PolOwn()
	if err != nil {
		return 0, err
	}
	if !have {
		if _, err := srv6IP("link", "add", srv6PolicyDevice, "arp", "off", "multicast", "off", "type", "dummy"); err != nil {
			return 0, err
		}
		// the kernel does not take an alias when it makes a device
		if _, err := srv6IP("link", "set", "dev", srv6PolicyDevice, "alias", srv6PolAlias); err != nil {
			_, _ = srv6IP("link", "del", "dev", srv6PolicyDevice)
			return 0, err
		}
		k.attached, k.mtu = 0, 0
	}
	ifc, err := net.InterfaceByName(srv6PolicyDevice)
	if err != nil {
		return 0, err
	}
	if k.attached != ifc.Index {
		if err := tcAttachEgress(ifc.Index, k.prog, srv6PolClassName); err != nil {
			return 0, err
		}
		k.attached = ifc.Index
	}
	if k.mtu != mtu || ifc.MTU != mtu || ifc.Flags&net.FlagUp == 0 {
		_ = writeSysctl("net/ipv6/conf/"+srv6PolicyDevice+"/addr_gen_mode", "1")
		if _, err := srv6IP("link", "set", "dev", srv6PolicyDevice, "mtu", strconv.Itoa(mtu), "up"); err != nil {
			return 0, err
		}
		k.mtu = mtu
	}
	return ifc.Index, nil
}

func (k *srv6PolicyKernel) RemoveDevice() error {
	k.attached, k.mtu = 0, 0
	if have, err := srv6PolOwn(); !have || err != nil {
		return err
	}
	_, err := srv6IP("link", "del", "dev", srv6PolicyDevice)
	return err
}

// Put writes a policy. The counters are made once and kept.
func (k *srv6PolicyKernel) Put(id uint32, val []byte) error {
	key := nlU32(id)
	if err := bpfMapOp(bpfMapLookup, k.stats, key, make([]byte, srv6PolStats)); errors.Is(err, syscall.ENOENT) {
		if err := bpfMapOp(bpfMapUpdate, k.stats, key, make([]byte, srv6PolStats)); err != nil {
			return err
		}
	}
	return bpfMapOp(bpfMapUpdate, k.pol, key, val)
}

func (k *srv6PolicyKernel) Del(id uint32) error {
	key := nlU32(id)
	_ = bpfMapOp(bpfMapDelete, k.stats, key, nil)
	if err := bpfMapOp(bpfMapDelete, k.pol, key, nil); !errors.Is(err, syscall.ENOENT) {
		return err
	}
	return nil
}

func (k *srv6PolicyKernel) Stats(id uint32) (c [3]uint64) {
	v := make([]byte, srv6PolStats)
	if bpfMapOp(bpfMapLookup, k.stats, nlU32(id), v) == nil {
		for i := range c {
			c[i] = binary.NativeEndian.Uint64(v[8*i:])
		}
	}
	return c
}

// Source sets the source address that End.B6.Encaps of the kernel gives its packets, unless
// somebody has set one; an invalid address takes ours back.
func (k *srv6PolicyKernel) Source(a netip.Addr) error {
	out, err := srv6IP("sr", "tunsrc", "show")
	if err != nil {
		return err
	}
	now := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(string(out)), "tunsrc addr"))
	ours, _ := os.ReadFile(srv6TunsrcSaved)
	if now != "::" && now != string(ours) {
		return nil
	}
	if !a.IsValid() {
		if len(ours) == 0 {
			return nil
		}
		_ = os.Remove(srv6TunsrcSaved)
		_, err = srv6IP("sr", "tunsrc", "set", "::")
		return err
	}
	if now == a.String() {
		return nil
	}
	_ = os.MkdirAll("/run/bgprouter", 0o755)
	if err := os.WriteFile(srv6TunsrcSaved, []byte(a.String()), 0o600); err != nil {
		return err
	}
	_, err = srv6IP("sr", "tunsrc", "set", a.String())
	return err
}
