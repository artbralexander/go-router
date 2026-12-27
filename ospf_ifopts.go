package main

// OSPFv2 interface settings that are read per packet or per timer, so that a change never
// resets an adjacency by itself:
//
//	interface eth0
//	 ip ospf retransmit-interval S          (default 5)
//	 ip ospf transmit-delay S               (default 1)
//	 ip ospf dead-interval minimal hello-multiplier N
//	 ip ospf message-digest-key ID md5 KEY  (several: the last one is the youngest)
//
// and "maximum-paths N" of router ospf and ipv6 router ospf.
//
// MD5 key change, as on IOS: the youngest key signs and every key is accepted. While some
// neighbor has not used the youngest key yet, or none is known, each packet is sent once
// per key, so a neighbor that has only the old one keeps the adjacency. So a key is
// changed by adding the new one on every router, then removing the old one everywhere.
//
// Fast hellos: hellos carry a hello interval of 0 and a dead interval of 1 second; the
// hello interval of a received hello is not compared then (IOS and FRR).

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// OSPFMD5Key is one MD5 key of an interface.
type OSPFMD5Key struct {
	KeyID int    `json:"key_id"`
	Key   string `json:"key"`
}

// md5Keys lists the MD5 keys, oldest first.
func (a *OSPFAuth) md5Keys() []OSPFMD5Key {
	return append([]OSPFMD5Key{{a.KeyID, a.Key}}, a.MoreKeys...)
}

// sendKey is the youngest MD5 key.
func (a *OSPFAuth) sendKey() OSPFMD5Key {
	if n := len(a.MoreKeys); n > 0 {
		return a.MoreKeys[n-1]
	}
	return OSPFMD5Key{a.KeyID, a.Key}
}

func (a *OSPFAuth) md5Key(id int) (OSPFMD5Key, bool) {
	for _, k := range a.md5Keys() {
		if k.KeyID == id {
			return k, true
		}
	}
	return OSPFMD5Key{}, false
}

// The three setters below read the authentication lines of IOS text, in any order.

func (a *OSPFAuth) setType(typ string) {
	switch {
	case typ == "null":
		*a = OSPFAuth{Type: "null"}
	case typ == "md5" || a.Type == "" || a.Type == "null":
		a.Type = typ
	}
}

func (a *OSPFAuth) setSimpleKey(key string) {
	if a.digest || a.Type == "null" {
		return // MD5 keys are configured: the simple password is not used
	}
	if a.Type == "" {
		a.Type = "simple"
	}
	a.Key = key
}

func (a *OSPFAuth) addDigestKey(id int, key string) {
	k := OSPFMD5Key{id, key}
	if !a.digest {
		*a = OSPFAuth{Type: "md5", KeyID: id, Key: key, digest: true}
		return
	}
	if a.KeyID == id {
		a.Key = key
		return
	}
	if i := slices.IndexFunc(a.MoreKeys, func(x OSPFMD5Key) bool { return x.KeyID == id }); i >= 0 {
		a.MoreKeys[i] = k
		return
	}
	a.MoreKeys = append(a.MoreKeys, k)
}

// lines renders the authentication as IOS does, without "ip ospf" (interface) or
// "area A virtual-link R" in front. Key chains are the interface's own (ios.go).
func (a *OSPFAuth) lines() []string {
	if a == nil {
		return nil
	}
	switch a.Type {
	case "null":
		return []string{"authentication null"}
	case "key-chain":
		return []string{"authentication key-chain " + a.KeyChain}
	case "md5":
		out := []string{"authentication message-digest"}
		for _, k := range a.md5Keys() {
			out = append(out, fmt.Sprintf("message-digest-key %d md5 %s", k.KeyID, k.Key))
		}
		return out
	}
	return []string{"authentication", "authentication-key " + a.Key}
}

// sendAuth lists the authentications to send a packet with: one, except during an MD5
// key change, when it is one per key, the youngest last. Caller holds o.mu.
func (i *ospfIface) sendAuth() []*OSPFAuth {
	a := i.auth()
	if a == nil || a.Type != "md5" || len(a.MoreKeys) == 0 {
		return []*OSPFAuth{a}
	}
	young := a.sendKey()
	all := len(i.nbrs) > 0
	for addr := range i.nbrs {
		if id, ok := i.rxKey[addr]; !ok || int(id) != young.KeyID {
			all = false
		}
	}
	if all {
		return []*OSPFAuth{a}
	}
	var out []*OSPFAuth
	for _, k := range a.md5Keys() {
		out = append(out, &OSPFAuth{Type: "md5", KeyID: k.KeyID, Key: k.Key})
	}
	return out
}

// noteKey records the MD5 key id of a verified packet from src.
func (i *ospfIface) noteKey(src netip.Addr, id uint8) {
	if a := i.auth(); a == nil || a.Type != "md5" {
		return
	}
	if i.rxKey == nil {
		i.rxKey = map[netip.Addr]uint8{}
	}
	i.rxKey[src] = id
}

// rxmt is the retransmission interval, txDelay what an LSA ages on the way out.
func (i *ospfIface) rxmt() time.Duration {
	if s := i.cfg.RetransmitInterval; s > 0 {
		return time.Duration(s) * time.Second
	}
	return rxmtInterval
}

func (i *ospfIface) txDelay() int { return max(i.cfg.TransmitDelay, 1) }

func (o *OSPF) helloForConf(ic OSPFIfaceConf) time.Duration {
	return o.helloFor(&ospfIface{cfg: ic})
}

// helloTimers sends the hello of an interface when it is due and drops the neighbors
// whose dead interval has passed. Caller holds o.mu.
func (o *OSPF) helloTimers(i *ospfIface, now time.Time) {
	if !now.Before(i.helloAt) {
		o.sendHello(i)
		i.helloAt = now.Add(o.helloFor(i))
	}
	dead := o.deadFor(i)
	for a, n := range i.nbrs {
		if now.Sub(n.last) <= dead || n.helper {
			continue
		}
		o.log.Warn("neighbor dead", "if", i.ifc.Name, "nbr", u32ToAddr(n.rid), "addr", n.addr)
		o.nbrDown(n)
		delete(i.nbrs, a)
		if !i.noDR() {
			o.neighborChange(i)
		}
	}
}

// syncFast runs the fast ticker only while an interface needs it. Caller holds o.mu.
func (o *OSPF) syncFast() {
	if o.fast == nil {
		return
	}
	d := time.Hour
	for _, ic := range o.cfg.Interfaces {
		if ic.HelloMultiplier > 0 {
			d = min(d, time.Second/time.Duration(4*ic.HelloMultiplier))
		}
	}
	o.fast.Reset(d)
}

// fastTimers is the tick of interfaces with sub-second hellos. Caller holds o.mu.
func (o *OSPF) fastTimers() {
	now := time.Now()
	for _, i := range o.ifaces {
		if i.cfg.HelloMultiplier > 0 && !i.passive {
			o.helloTimers(i, now)
		}
	}
}

// maxPaths is the number of equal-cost paths to install.
func (o *IGPOptions) maxPaths() int {
	if o.MaximumPaths > 0 {
		return o.MaximumPaths
	}
	return 8
}

func (ic *OSPFIfaceConf) validateTimers() error {
	where := "ospf interface " + ifLabel(ic.Name, ic.Address)
	if m := ic.HelloMultiplier; m != 0 && (m < 3 || m > 20) {
		return fmt.Errorf("%s: hello-multiplier must be 3-20", where)
	}
	for _, v := range []int{ic.RetransmitInterval, ic.TransmitDelay} {
		if v < 0 || v > 65535 {
			return fmt.Errorf("%s: retransmit-interval and transmit-delay are 1-65535 seconds", where)
		}
	}
	return ic.OSPF2IfaceOpts.validate(where) // ospf2_opts.go
}

func (ic *OSPFIfaceConf) timerLines() []string {
	var out []string
	if ic.HelloMultiplier > 0 {
		out = append(out, fmt.Sprintf("dead-interval minimal hello-multiplier %d", ic.HelloMultiplier))
	}
	if ic.RetransmitInterval > 0 {
		out = append(out, fmt.Sprintf("retransmit-interval %d", ic.RetransmitInterval))
	}
	if ic.TransmitDelay > 0 {
		out = append(out, fmt.Sprintf("transmit-delay %d", ic.TransmitDelay))
	}
	return append(out, ic.OSPF2IfaceOpts.lines()...) // ospf2_opts.go
}

// ---- grammar

func addOSPFIfaceGrammar(g map[string]*cliNode) {
	secs := func(word, help string, set func(i *OSPFIfaceConf, v int)) *cliNode {
		return kw(word, help, param("<1-65535>", "Seconds").set(func(b *iosB, t []string) error {
			set(b.ospfIf(b.iface), atoi(t[3]))
			return nil
		}))
	}
	ospf := childNamed(childNamed(g[modeIf], "ip"), "ospf")
	ospf.children = append(ospf.children,
		frrIfNode(func(b *iosB, _ []string) *FRRIface { return &b.ospfIf(b.iface).FRRIface },
			kw("ti-lfa", "Repair with segment routing", kw("disable", "Routes over the interface get no TI-LFA repair path").set(func(b *iosB, _ []string) error {
				b.ospfIf(b.iface).NoTILFA = true
				return nil
			}))),
		secs("retransmit-interval", "Time between retransmitting lost link state advertisements", func(i *OSPFIfaceConf, v int) { i.RetransmitInterval = v }),
		secs("transmit-delay", "Link state transmit delay", func(i *OSPFIfaceConf, v int) { i.TransmitDelay = v }))
	dead := childNamed(ospf, "dead-interval")
	dead.children = append(dead.children, kw("minimal", "Set to 1 second",
		kw("hello-multiplier", "Set multiplier for Hellos",
			param("<3-20>", "Number of Hellos sent within 1 second").set(func(b *iosB, t []string) error {
				i := b.ospfIf(b.iface)
				i.HelloMultiplier, i.DeadInterval = atoi(t[5]), 0
				return nil
			}).key(3))))
}

func maxPathsGrammar(opts func(b *iosB) *IGPOptions) *cliNode {
	return kw("maximum-paths", "Forward packets over multiple paths",
		param("<1-32>", "Number of paths (default 8)").set(func(b *iosB, t []string) error {
			opts(b).MaximumPaths = atoi(t[1])
			return nil
		}))
}
