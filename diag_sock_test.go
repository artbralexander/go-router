package main

import (
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"testing"
)

func diagMsg(fam, state byte, src []byte, sport uint16, dst []byte, dport uint16, ifindex, inode uint32) []byte {
	b := make([]byte, 72)
	b[0], b[1] = fam, state
	binary.BigEndian.PutUint16(b[4:], sport)
	binary.BigEndian.PutUint16(b[6:], dport)
	copy(b[8:], src)
	copy(b[24:], dst)
	binary.NativeEndian.PutUint32(b[40:], ifindex)
	binary.NativeEndian.PutUint32(b[68:], inode)
	return b
}

func TestParseInetDiag(t *testing.T) {
	if r := inetDiagReq(10, 6); len(r) != 56 || r[0] != 10 || r[1] != 6 || binary.NativeEndian.Uint32(r[4:]) != 0xffffffff {
		t.Errorf("request % x", r)
	}
	e, ok := parseInetDiag(diagMsg(2, 10, []byte{0, 0, 0, 0}, 22, []byte{0, 0, 0, 0}, 0, 0, 7), 6)
	if !ok || e.Proto != "tcp" || e.Local != "*:22" || e.Remote != "*:*" || e.State != "LISTEN" || e.Inode != 7 {
		t.Errorf("%+v", e)
	}
	v6 := make([]byte, 16)
	v6[0], v6[1], v6[15] = 0x20, 0x01, 1
	e, _ = parseInetDiag(diagMsg(10, 1, v6, 179, v6, 40000, 5, 0), 6)
	if e.Proto != "tcp6" || e.Local != "[2001::1]:179" || e.State != "ESTABLISHED" || e.ifindex != 5 {
		t.Errorf("%+v", e)
	}
	e, _ = parseInetDiag(diagMsg(2, 7, []byte{10, 0, 0, 1}, 53, nil, 0, 0, 0), 17)
	if e.Proto != "udp" || e.State != "OPEN" || e.Local != "10.0.0.1:53" {
		t.Errorf("%+v", e)
	}
	if _, ok := parseInetDiag(make([]byte, 10), 6); ok {
		t.Error("short message accepted")
	}
}

func TestCLIOpenPorts(t *testing.T) {
	old := socketsFn
	defer func() { socketsFn = old }()
	socketsFn = func() ([]SocketEntry, error) {
		return []SocketEntry{
			{Proto: "tcp", Local: "*:22", Remote: "*:*", State: "LISTEN", Process: "sshd", PID: 12},
			{Proto: "udp", Local: "*:53", Remote: "*:*", State: "OPEN", Device: "red", Process: "bgprouter", PID: 1},
			{Proto: "udp", Local: "*:67", Remote: "*:*", State: "OPEN", Device: "eth1"},
		}, nil
	}
	c, out, _ := diagRig(t)
	got := cliRun(t, c, out, "show control-plane host open-ports")
	wantLines(t, got, "Prot  Local Address", "tcp   *:22", "LISTEN", "sshd(12)", "vrf red", "eth1")
	got = cliRun(t, c, out, "show control-plane host open-ports vrf red")
	if !strings.Contains(got, "*:53") || strings.Contains(got, "*:22") {
		t.Errorf("vrf filter:\n%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show control-plane host open-ports vrf blue"), "% VRF blue does not exist")
}

func TestCLIMACAddress(t *testing.T) {
	old := diagTestRoutes
	defer func() { diagTestRoutes = old }()
	diagTestRoutes = func(mux *http.ServeMux) {
		mux.HandleFunc("/api/l2", func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"macs":[{"mac":"aa:bb:cc:00:00:01","vlan":10,"port":"eth1"},{"mac":"aa:bb:cc:00:00:02","vlan":10,"port":"eth2","static":true}]}`)
		})
	}
	c, out, _ := diagRig(t)
	got := cliRun(t, c, out, "show mac address-table address aabb.cc00.0002")
	if !strings.Contains(got, "eth2") || strings.Contains(got, "eth1") || !strings.Contains(got, "STATIC") {
		t.Errorf("%s", got)
	}
	wantLines(t, cliRun(t, c, out, "show mac address-table address aa:bb:cc:00:00:09"), "Total Mac Addresses for this criterion: 0")
	wantLines(t, cliRun(t, c, out, "show mac address-table address nonsense"), "% Invalid input")
}
