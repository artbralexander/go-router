package main

// IOS grammar of the bridge firewall (fw_bridge.go): "mac access-list extended
// NAME" with its entries, and "mac access-group NAME in" on a layer 2 port.

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const modeMACACL = "config-ext-macl"

func init() { modePrompt[modeMACACL] = "config-ext-macl" }

func (b *iosB) macACL(name string) *MACAccessList {
	f := b.fw()
	for i := range f.MACAccessLists {
		if f.MACAccessLists[i].Name == name {
			return &f.MACAccessLists[i]
		}
	}
	f.MACAccessLists = append(f.MACAccessLists, MACAccessList{Name: name})
	return &f.MACAccessLists[len(f.MACAccessLists)-1]
}

// parseMACACE reads "permit|deny SRC DST [TYPE MASK]" from t[at:].
func parseMACACE(t []string, at int) (MACACE, error) {
	e := MACACE{Action: t[at]}
	i := at + 1
	addr := func() (string, error) {
		if i >= len(t) {
			return "", fmt.Errorf("incomplete entry")
		}
		switch t[i] {
		case "any":
			i++
			return "any", nil
		case "host":
			if i+1 >= len(t) {
				return "", fmt.Errorf("host needs a MAC address")
			}
			i += 2
			return "host " + ciscoMAC(t[i-1]), nil
		}
		if i+1 >= len(t) {
			return "", fmt.Errorf("a MAC address needs its wildcard bits")
		}
		i += 2
		return ciscoMAC(t[i-2]) + " " + ciscoMAC(t[i-1]), nil
	}
	var err error
	if e.Source, err = addr(); err != nil {
		return e, err
	}
	if e.Destination, err = addr(); err != nil {
		return e, err
	}
	if i < len(t) {
		if i+1 >= len(t) {
			return e, fmt.Errorf("an EtherType needs its mask (0x0 to match exactly)")
		}
		typ, err := strconv.ParseInt(t[i], 0, 32)
		if err != nil {
			return e, fmt.Errorf("bad EtherType %q", t[i])
		}
		mask, err := strconv.ParseInt(t[i+1], 0, 32)
		if err != nil {
			return e, fmt.Errorf("bad EtherType mask %q", t[i+1])
		}
		n := int(typ)
		e.EtherType, e.EtherMask = &n, int(mask)
	}
	_, err = macACEMatches(e)
	return e, err
}

// addBridgeFWGrammar adds the MAC access lists and "mac access-group".
func addBridgeFWGrammar(g map[string]*cliNode) {
	set := func(b *iosB, t []string, at int) error {
		e, err := parseMACACE(t, at)
		if err != nil {
			return err
		}
		if at == 1 {
			e.Sequence = atoi(t[0])
		}
		l := b.macACL(b.fwst.macl)
		l.Entries = append(l.Entries, e)
		return nil
	}
	entry := func(at int) []*cliNode {
		f := func(b *iosB, t []string) error { return set(b, t, at) }
		typ := param("TYPE", "EtherType, as 0x806 or 2054",
			param("MASK", "EtherType wildcard bits (0x0 matches the type exactly)").set(f).many())
		dst := func() []*cliNode {
			end := func(n *cliNode) *cliNode { n.set(f).many(); n.children = append(n.children, typ); return n }
			return []*cliNode{
				end(kw("any", "Any destination MAC address")),
				kw("host", "A single destination MAC address", end(param("H.H.H", "Destination MAC address"))),
				param("H.H.H", "Destination MAC address", end(param("H.H.H", "Destination wildcard bits"))),
			}
		}
		src := []*cliNode{
			kw("any", "Any source MAC address", dst()...),
			kw("host", "A single source MAC address", param("H.H.H", "Source MAC address", dst()...)),
			param("H.H.H", "Source MAC address", param("H.H.H", "Source wildcard bits", dst()...)),
		}
		return []*cliNode{
			kw("permit", "Specify frames to forward", src...),
			kw("deny", "Specify frames to drop", src...),
		}
	}
	g[modeMACACL] = kw("", "", append(entry(0), param("<1-2147483647>", "Sequence number", entry(1)...))...)
	macl := kw("access-list", "MAC access list",
		kw("extended", "Extended MAC access list",
			param("WORD", "Access list name").enter(modeMACACL).set(func(b *iosB, t []string) error {
				if err := validObjName(t[3]); err != nil {
					return err
				}
				b.fwst.macl = t[3]
				b.macACL(t[3])
				return nil
			})))
	group := kw("access-group", "Filter the frames entering this layer 2 port that are not IP",
		param("WORD", "MAC access list name",
			kw("in", "Filter incoming frames").set(func(b *iosB, t []string) error {
				f := b.fw()
				f.MACAccessGroups = append(slices.DeleteFunc(f.MACAccessGroups, func(x MACAccessGroup) bool {
					return x.Interface == b.iface
				}), MACAccessGroup{Interface: b.iface, List: t[2]})
				return nil
			})))
	attach := func(nodes *[]*cliNode, n *cliNode, help string) {
		for _, c := range *nodes {
			if c.word == "mac" && !c.param {
				c.children = append(c.children, n)
				return
			}
		}
		*nodes = append(*nodes, kw("mac", help, n))
	}
	attach(&g[modeGlobal].children, macl, "MAC configuration commands")
	attach(&g[modeIf].children, group, "MAC configuration of the interface")
}

// renderMACACLs writes the MAC access lists.
func renderMACACLs(f *FirewallConfig, w func(int, string, ...any), sep func()) {
	for _, l := range f.MACAccessLists {
		w(0, "mac access-list extended %s", l.Name)
		for _, e := range l.Entries {
			w(1, "%d %s", e.Sequence, macACEText(e))
		}
	}
	if len(f.MACAccessLists) > 0 {
		sep()
	}
}

// macAccessGroupLines are the interface lines of the MAC access groups.
func macAccessGroupLines(f *FirewallConfig, add func(iface, line string)) {
	for _, g := range f.MACAccessGroups {
		add(g.Interface, "mac access-group "+strings.TrimSpace(g.List)+" in")
	}
}
