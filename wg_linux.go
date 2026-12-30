package main

// WireGuard devices over netlink: links through rtnetlink, configuration through the
// "wireguard" generic netlink family. The messages are built in wg_msg.go.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
)

type wgKernel struct {
	rt     *nlSock
	gen    *nlSock
	family uint16
	alias  string // owner mark of the devices this handle may change
}

func newWGKernel() (wgDataplane, error) { return newWGKernelAs(wgOwnerAlias) }

// wgFenceMark reads the rules of the mesh's nftables table (wgRulesMark).
func wgFenceMark() (string, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return "", err
	}
	defer s.Close()
	msgs, err := s.dump(nftMsgGetRule, wgFenceQuery())
	if errors.Is(err, syscall.ENOENT) {
		return "", nil // no such table
	}
	if err != nil {
		return "", err
	}
	var rules [][]byte
	for _, m := range msgs {
		if m.Header.Flags&nlmFDumpIntr != 0 {
			return "", errors.New("the ruleset changed while it was read")
		}
		rules = append(rules, m.Data)
	}
	return wgRulesMark(rules)
}

func newWGKernelAs(alias string) (wgDataplane, error) {
	rt, err := newNLSock()
	if err != nil {
		return nil, err
	}
	gen, err := newNLSockProto(syscall.NETLINK_GENERIC)
	if err != nil {
		rt.Close()
		return nil, err
	}
	reply, err := gen.query(genlIDCtrl, genlGetFamilyBody(wgGenlName))
	if err == nil {
		var id uint16
		if id, err = genlFamilyID(reply); err == nil {
			return &wgKernel{rt: rt, gen: gen, family: id, alias: alias}, nil
		}
	}
	rt.Close()
	gen.Close()
	if errors.Is(err, syscall.ENOENT) {
		return nil, fmt.Errorf("the kernel has no WireGuard (load the wireguard module)")
	}
	return nil, fmt.Errorf("wireguard generic netlink family: %w", err)
}

func (k *wgKernel) Close() error {
	k.gen.Close()
	return k.rt.Close()
}

// CreateDevice adds a WireGuard device and marks it as ours. A device of that name
// that is ours already is kept; one that is not ours is refused, never adopted.
func (k *wgKernel) CreateDevice(name string) error {
	err := k.rt.request(syscall.RTM_NEWLINK, syscall.NLM_F_CREATE|syscall.NLM_F_EXCL, wgLinkCreateBody(name))
	if errors.Is(err, syscall.EEXIST) {
		if !ownedDevice(name, k.alias) {
			return fmt.Errorf("create %s: an interface of that name exists and is not managed by the router", name)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", name, err)
	}
	i, err := net.InterfaceByName(name)
	if err == nil {
		err = k.rt.request(syscall.RTM_NEWLINK, 0, linkAliasBody(i.Index, k.alias))
	}
	if err != nil {
		// Only this creation path may roll back an unmarked device.
		if i != nil {
			_ = k.rt.request(syscall.RTM_DELLINK, 0, ifInfoMsg(i.Index, 0, 0))
		}
		return fmt.Errorf("mark %s: %w", name, err)
	}
	return nil
}

func ownedDevice(name, owner string) bool {
	alias, err := os.ReadFile("/sys/class/net/" + name + "/ifalias")
	return err == nil && strings.TrimSuffix(string(alias), "\n") == owner
}

func wgOwnedIndex(name, owner string) (int, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	if !ownedDevice(name, owner) {
		return 0, fmt.Errorf("interface %s is not managed by the router", name)
	}
	current, err := net.InterfaceByName(name)
	if err != nil || current.Index != i.Index {
		return 0, fmt.Errorf("interface %s changed during ownership check", name)
	}
	return i.Index, nil
}

func (k *wgKernel) DeleteDevice(name string) error {
	index, err := wgOwnedIndex(name, k.alias)
	if err != nil {
		if _, statErr := os.Stat("/sys/class/net/" + name); errors.Is(statErr, os.ErrNotExist) {
			return nil // already gone
		}
		return err
	}
	return k.rt.request(syscall.RTM_DELLINK, 0, ifInfoMsg(index, 0, 0))
}

func (k *wgKernel) SetLink(name string, master, mtu int) error {
	index, err := wgOwnedIndex(name, k.alias)
	if err != nil {
		return err
	}
	return k.rt.request(syscall.RTM_NEWLINK, 0, linkSetBody(index, master, mtu))
}

func (k *wgKernel) Device(name string) (*wgDeviceState, error) {
	msgs, err := k.gen.dump(k.family, wgGetDeviceBody(name))
	if err != nil {
		return nil, fmt.Errorf("wireguard %s: %w", name, err)
	}
	var bodies [][]byte
	for _, m := range msgs {
		bodies = append(bodies, m.Data)
	}
	return wgParseDevice(bodies)
}

func (k *wgKernel) Configure(c *wgDeviceChange) error {
	index, err := wgOwnedIndex(c.Name, k.alias)
	if err != nil {
		return err
	}
	bodies, err := wgSetDeviceBodiesAt(c, index)
	if err != nil {
		return err
	}
	for _, b := range bodies {
		if err := k.gen.request(k.family, 0, b); err != nil {
			return fmt.Errorf("wireguard %s: %w", c.Name, err)
		}
	}
	return nil
}

// Owned lists WireGuard devices with our owner alias (from sysfs).
func (k *wgKernel) Owned() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range ifs {
		if ownedDevice(i.Name, k.alias) {
			out = append(out, i.Name)
		}
	}
	return out, nil
}
