//go:build linux

package main

// Port access control in a kernel: the programs pass the verifier, and a port of a real
// bridge passes, refuses, changes its VLAN and filters. Needs root, iproute2 and
// nftables:
//
//	docker run --rm --privileged --network none -v "$(pwd -W):/src" -w /src golang:1.24 \
//	  go test -count=1 -run Dot1xKernel .
//
// (that image has neither tool: install them first, or use "bash lab/test.sh root").

import (
	"encoding/binary"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// kernelWire is a host: a raw socket on the far end of a port.
type kernelWire struct {
	t   *testing.T
	fd  int
	idx int
}

func newKernelWire(t *testing.T, dev string) *kernelWire {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	w := &kernelWire{t, fd, sysfsIfindex(dev)}
	if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(syscall.ETH_P_ALL), Ifindex: w.idx}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *kernelWire) send(f []byte) {
	w.t.Helper()
	if err := syscall.Sendto(w.fd, f, 0, &syscall.SockaddrLinklayer{Ifindex: w.idx, Halen: 6}); err != nil {
		w.t.Fatal(err)
	}
}

// heard waits for a frame with the marker.
func (w *kernelWire) heard(marker string, wait time.Duration) bool {
	w.t.Helper()
	buf := make([]byte, 2048)
	for end := time.Now().Add(wait); time.Now().Before(end); {
		n, from, err := syscall.Recvfrom(w.fd, buf, syscall.MSG_DONTWAIT)
		if err != nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype != syscall.PACKET_OUTGOING && strings.Contains(string(buf[:n]), marker) {
			return true
		}
	}
	return false
}

// markedFrame is an IPv4 UDP packet to everybody with a marker in it.
func markedFrame(src [6]byte, dport uint16, marker string) []byte {
	f := append([]byte{255, 255, 255, 255, 255, 255}, src[:]...)
	f = append(f, 8, 0)
	ip := []byte{0x45, 0, 0, byte(28 + len(marker)), 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 10, 192, 0, 2, 255}
	sum := uint32(0)
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(ip[10:], ^uint16(sum))
	f = append(f, ip...)
	f = binary.BigEndian.AppendUint16(f, 1000)
	f = binary.BigEndian.AppendUint16(f, dport)
	f = binary.BigEndian.AppendUint16(f, uint16(8+len(marker)))
	f = append(append(f, 0, 0), marker...)
	for len(f) < 60 {
		f = append(f, 0)
	}
	return f
}

func TestDot1xKernelPort(t *testing.T) {
	pwKernelRoot(t)
	for _, tool := range []string{"ip", "bridge", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	sh := func(s string) string {
		t.Helper()
		out, err := exec.Command("sh", "-c", s).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", s, err, out)
		}
		return string(out)
	}
	clean := func() {
		_ = exec.Command("sh", "-c", "ip link del d1xbr; ip link del d1xp1; ip link del d1xp2; ip link del d1xp3; nft delete table netdev bgprouter_dot1x").Run()
	}
	clean()
	defer clean()
	// two access ports in VLAN 10 and one in VLAN 30 of a bridge
	sh("ip link add d1xbr type bridge vlan_filtering 1 && ip link set d1xbr up")
	for p, vlan := range map[string]string{"1": "10", "2": "10", "3": "30"} {
		sh("ip link add d1xp" + p + " type veth peer name d1xh" + p + " && ip link set d1xp" + p + " master d1xbr" +
			// the far end belongs to a host in this test: the kernel must not speak there
			" && ip link set d1xh" + p + " addrgenmode none && sysctl -qw net.ipv6.conf.d1xh" + p + ".disable_ipv6=1" +
			" && bridge vlan del dev d1xp" + p + " vid 1 && bridge vlan add dev d1xp" + p + " vid " + vlan + " pvid untagged" +
			" && ip link set d1xp" + p + " up && ip link set d1xh" + p + " up")
	}
	time.Sleep(200 * time.Millisecond)
	h1, h2, h3 := newKernelWire(t, "d1xh1"), newKernelWire(t, "d1xh2"), newKernelWire(t, "d1xh3")

	r := &dot1xRig{t: t, now: time.Now(), nets: true}
	grant := dot1xGrant{}
	r.server = func(q dot1xAsk) dot1xAnswer { return dot1xAnswer{Code: radAccessAccept, Server: "R/R", Grant: grant} }
	d := newDot1x(openDot1xBackend, r)
	d.running = true
	d.file = filepath.Join(t.TempDir(), "s.json")
	port := "ip access-list extended NOWEB\n deny udp any any eq 80\n permit ip any any\ninterface d1xp1\n switchport mode access\n switchport access vlan 10\n authentication port-control auto\n authentication order mab dot1x\n dot1x pae authenticator\n mab\n authentication violation protect\n"
	cfg := func(text string) *Config {
		c, err := parseIOS(dot1xTestHead + text)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := d.configure(cfg(port)); err != nil {
		t.Fatalf("the kernel refuses it: %v", err)
	}
	defer d.shutdown(false)
	turn := func() { // what the daemon does until the answers are in
		d.tick()
		for _, a := range r.asks {
			a()
		}
		r.asks = nil
		d.tick()
	}
	host, other := mac1x(1), mac1x(2)
	const long, short = 2 * time.Second, 200 * time.Millisecond

	h1.send(markedFrame(host, 9, "closed-1"))
	h2.send(markedFrame(other, 9, "closed-2"))
	if h2.heard("closed-1", short) {
		t.Fatal("a closed port forwards")
	}
	if h1.heard("closed-2", short) {
		t.Fatal("a closed port sends")
	}
	if fdb := sh("bridge fdb show br d1xbr"); strings.Contains(fdb, "02:00:00:00:01:01") {
		t.Fatalf("the bridge learned an address on a closed port:\n%s", fdb)
	}
	if s := d.ports["d1xp1"].hosts[host]; s != nil {
		t.Fatal("a session before the daemon looked")
	}
	turn()
	h1.send(markedFrame(host, 9, "open-1"))
	toHost := markedFrame(other, 9, "open-2")
	copy(toHost, host[:]) // what is sent to everybody is on no host's account
	h2.send(toHost)
	if !h2.heard("open-1", long) || !h1.heard("open-2", long) {
		t.Fatalf("an authorized host cannot talk: %+v", d.status())
	}
	if st := d.status().Ports[0].Sessions; len(st) != 1 || st[0].InPackets == 0 || st[0].OutPackets == 0 {
		t.Fatalf("counters: %+v", st)
	}
	h1.send(markedFrame(mac1x(9), 9, "stranger"))
	if h2.heard("stranger", short) {
		t.Fatal("another host's frame passes")
	}
	turn()
	if p := d.ports["d1xp1"]; p.viols != 1 || len(p.hosts) != 1 {
		t.Fatalf("the stranger is not noticed: %+v", d.status())
	}

	// EAPOL reaches the daemon and nobody else
	before := d.status().Ports[0].RxEAPOL
	start := append(append(append([]byte{}, paeGroup[:]...), host[:]...), 0x88, 0x8e, 1, 1, 0, 0)
	h1.send(append(append(start, "eapol-start"...), make([]byte, 40)...))
	uni := append(append([]byte{2, 0, 0, 0, 1, 2}, host[:]...), 0x88, 0x8e, 1, 1, 0, 0)
	h1.send(append(append(uni, "eapol-unicast"...), make([]byte, 40)...))
	if h2.heard("eapol-", short) {
		t.Fatal("EAPOL crosses the bridge")
	}
	if n := d.status().Ports[0].RxEAPOL - before; n != 1 {
		t.Fatalf("the daemon saw %d EAPOL frames, want 1", n)
	}
	if err := d.be.Send("d1xp1", host, eapPacket{eapRequest, 1, eapIdentity, []byte("who-are-you")}.encode()); err != nil {
		t.Fatal(err)
	}
	if !h1.heard("who-are-you", long) {
		t.Fatal("the router's EAPOL does not leave a port")
	}

	// a VLAN and an access list from the server
	grant = dot1xGrant{VLAN: "30", Filter: "NOWEB"}
	if _, err := d.clear("d1xp1", "", false); err != nil {
		t.Fatal(err)
	}
	h1.send(markedFrame(host, 9, "cleared"))
	if h2.heard("cleared", short) || h3.heard("cleared", short) {
		t.Fatal("passes after the session ended")
	}
	turn()
	h1.send(markedFrame(host, 80, "web"))
	h1.send(markedFrame(host, 9, "in-30"))
	if !h3.heard("in-30", long) {
		t.Fatalf("not in VLAN 30: %+v\n%s\n%s", d.status(), sh("bridge vlan show"), sh("nft list ruleset"))
	}
	if h3.heard("web", short) || h2.heard("in-30", short) {
		t.Fatal("the access list or the VLAN does not hold")
	}
	h1.send(markedFrame(host, 80, "web"))
	if h3.heard("web", short) {
		t.Fatal("the access list does not filter")
	}
	if v := sh("bridge vlan show dev d1xp1"); strings.Contains(v, "10") || !strings.Contains(v, "30 PVID") {
		t.Fatalf("VLANs:\n%s", v)
	}

	// the daemon dies: what is open ends with its time
	k := d.be.(*dot1xKernel)
	idx := k.Index("d1xp1")
	if err := k.Put(dmHost, dot1xHostKey(idx, host), dot1xHostVal(k.Now()+uint64(700*time.Millisecond), dot1xUntagged)); err != nil {
		t.Fatal(err)
	}
	h1.send(markedFrame(host, 9, "in-time"))
	if !h3.heard("in-time", 600*time.Millisecond) {
		t.Fatal("closed before its time")
	}
	time.Sleep(800 * time.Millisecond)
	h1.send(markedFrame(host, 9, "too-late"))
	if h3.heard("too-late", short) {
		t.Fatal("open after its time")
	}

	// a restart takes the session over
	d.shutdown(true)
	h1.send(markedFrame(host, 9, "daemon-gone"))
	if !h3.heard("daemon-gone", long) {
		t.Fatal("an authorized host is cut off while the router restarts")
	}
	h1.send(markedFrame(mac1x(9), 9, "stranger-2"))
	if h3.heard("stranger-2", short) {
		t.Fatal("a stopped router leaves the port open")
	}
	e := newDot1x(openDot1xBackend, r)
	e.running = true
	e.file = d.file
	if err := e.configure(cfg(port)); err != nil {
		t.Fatal(err)
	}
	h1.send(markedFrame(host, 9, "back"))
	if !h3.heard("back", long) || len(e.ports["d1xp1"].hosts) != 1 {
		t.Fatalf("the session did not survive: %+v", e.status())
	}

	// without port access control nothing is left
	if err := e.configure(cfg("")); err != nil {
		t.Fatal(err)
	}
	h1.send(markedFrame(mac1x(9), 9, "all-open"))
	if !h2.heard("all-open", long) {
		t.Fatal("the port is not open, or not back in VLAN 10")
	}
	if f := sh("tc filter show dev d1xp1 ingress; tc filter show dev d1xp1 egress; nft list tables"); strings.Contains(f, "1x") {
		t.Fatalf("left behind:\n%s", f)
	}
}
