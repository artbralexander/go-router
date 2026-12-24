package main

import (
	"io"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type proxyJoin struct {
	mu  *sync.Mutex
	set map[sgKey]bool
	k   sgKey
}

func (j proxyJoin) Close() error { j.mu.Lock(); delete(j.set, j.k); j.mu.Unlock(); return nil }

// A provider that sends streams to hosts, without PIM and without an RP.
func TestIGMPProxy(t *testing.T) {
	t.Parallel()
	l := newPIMLab(t)
	r := l.router("R", "1.1.1.1", PIMConfig{}, []pimRoute{pfxRoute("0.0.0.0/0", "192.0.2.1", "R-a")},
		pimLabIf{seg: "wan", addr: "192.0.2.2/24"}, pimLabIf{seg: "lan", addr: "10.0.0.1/24"}, pimLabIf{seg: "lan2", addr: "10.0.2.1/24"})
	waitFor(t, 5*time.Second, "the interfaces", func() bool { return len(r.status().Interfaces) == 3 })
	var mu sync.Mutex
	joined := map[sgKey]bool{}
	r.pim.mu.Lock()
	r.pim.joinGroup = func(ifc *ifaceInfo, g, s netip.Addr) (io.Closer, error) {
		k := sgKey{s, g}
		mu.Lock()
		joined[k] = ifc.Name == "R-a"
		mu.Unlock()
		return proxyJoin{&mu, joined, k}, nil
	}
	cfg := *r.pim.cfg
	r.pim.mu.Unlock()
	cfg.Interfaces = append([]PIMIfaceConf(nil), cfg.Interfaces...)
	cfg.Interfaces[0].ProxyService, cfg.Interfaces[1].ProxyTo = true, "R-a"
	if err := r.pim.Reconfigure(&cfg, ip("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	hellos := r.status().Interfaces[0].HelloTx
	has := func(s, g string) bool {
		k := sgKey{G: ip(g)}
		if s != "" {
			k.S = ip(s)
		}
		mu.Lock()
		defer mu.Unlock()
		return joined[k]
	}
	const src = "198.51.100.9"
	h, other, wan := l.host("lan", "10.0.0.5"), l.host("lan2", "10.0.2.5"), l.host("wan", "192.0.2.5")
	h.join("239.5.5.5", false)
	h.join("232.5.5.5", true, src)
	other.join("239.6.6.6", false) // its interface is not behind the proxy
	wan.join("239.7.7.7", false)   // another customer
	waitFor(t, 10*time.Second, "the memberships upstream", func() bool { return has("", "239.5.5.5") && has(src, "232.5.5.5") })
	l.stream("wan", src, "239.5.5.5")
	l.stream("wan", src, "232.5.5.5")
	waitFor(t, 10*time.Second, "the streams on the LAN", func() bool { return h.got(src, "239.5.5.5") > 3 && h.got(src, "232.5.5.5") > 3 })
	if has("", "239.6.6.6") || has("", "239.7.7.7") {
		t.Errorf("joined upstream: %v", joined)
	}
	up := r.status().Interfaces[0]
	if !up.Proxy || len(up.Proxied) != 2 || up.HelloTx != hellos {
		t.Errorf("upstream interface: %+v", up)
	}
	h.leave("239.5.5.5")
	waitFor(t, 10*time.Second, "the leave upstream", func() bool { return !has("", "239.5.5.5") })
	cfg.Interfaces = append([]PIMIfaceConf(nil), cfg.Interfaces...)
	cfg.Interfaces[0].ProxyService = false
	if err := r.pim.Reconfigure(&cfg, ip("1.1.1.1")); err != nil {
		t.Fatal(err)
	}
	if has(src, "232.5.5.5") {
		t.Error("still a member without the proxy")
	}
}

func TestProxyText(t *testing.T) {
	text := "hostname r1\nrouter-id 1.1.1.1\nip multicast-routing\nipv6 multicast-routing\ninterface eth0\n ip igmp proxy-service\n ipv6 mld host-proxy\ninterface eth1\n ip igmp mroute-proxy eth0\nend\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range []string{" ip igmp proxy-service", " ipv6 mld host-proxy", " ip igmp mroute-proxy eth0"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("not rendered: %q\n%s", l, out)
		}
	}
	if _, err := parseIOS(strings.Replace(text, "mroute-proxy eth0", "mroute-proxy eth1", 1)); err == nil {
		t.Error("an interface that is its own upstream is accepted")
	}
}
