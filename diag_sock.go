package main

// "show control-plane host open-ports": the router's own TCP and UDP sockets, read
// with sock_diag (inet_diag), with the device or VRF each is bound to and the process
// that holds it. The request encoder and reply parser are portable.

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
)

// SocketEntry is one socket.
type SocketEntry struct {
	Proto   string `json:"proto"` // tcp, tcp6, udp, udp6
	Local   string `json:"local"`
	Remote  string `json:"remote"`
	State   string `json:"state"`
	Device  string `json:"device,omitempty"` // SO_BINDTODEVICE: a VRF or an interface
	VRF     string `json:"vrf,omitempty"`
	Process string `json:"process,omitempty"`
	PID     int    `json:"pid,omitempty"`
	Inode   uint32 `json:"-"`
	ifindex int
}

var tcpStates = []string{"", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING"}

// inetDiagReq is an inet_diag_req_v2 for every socket of a family and protocol.
func inetDiagReq(family, proto byte) []byte {
	b := make([]byte, 56)
	b[0], b[1] = family, proto
	binary.NativeEndian.PutUint32(b[4:], 0xffffffff) // every state
	return b
}

// parseInetDiag parses an inet_diag_msg.
func parseInetDiag(b []byte, proto byte) (SocketEntry, bool) {
	var e SocketEntry
	if len(b) < 72 {
		return e, false
	}
	fam, state := b[0], b[1]
	addr := func(off int) netip.Addr {
		if fam == syscall_AF_INET {
			return netip.AddrFrom4([4]byte(b[off : off+4]))
		}
		return netip.AddrFrom16([16]byte(b[off : off+16])).Unmap()
	}
	sport, dport := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:])
	e.Local = sockAddr(addr(8), sport)
	e.Remote = sockAddr(addr(24), dport)
	e.ifindex = int(binary.NativeEndian.Uint32(b[40:]))
	e.Inode = binary.NativeEndian.Uint32(b[68:])
	e.Proto = map[byte]string{6: "tcp", 17: "udp"}[proto]
	if fam == syscall_AF_INET6 {
		e.Proto += "6"
	}
	if int(state) < len(tcpStates) {
		e.State = tcpStates[state]
	}
	if proto == 17 {
		e.State = map[bool]string{true: "CONNECTED", false: "OPEN"}[state == 1]
	}
	return e, true
}

func sockAddr(a netip.Addr, port uint16) string {
	h := a.String()
	if a.IsUnspecified() {
		h = "*"
	}
	p := strconv.Itoa(int(port))
	if port == 0 {
		p = "*"
	}
	if a.Is6() && !a.IsUnspecified() {
		return "[" + h + "]:" + p
	}
	return h + ":" + p
}

// socketsFn reads the sockets; tests replace it.
var socketsFn = kernelSockets

func socketsAPI(mux *http.ServeMux, vrfs func() []string, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/diag/sockets", func(w http.ResponseWriter, req *http.Request) {
		vrf := req.URL.Query().Get("vrf")
		known := vrfs()
		isVRF := map[string]bool{}
		for _, v := range known {
			isVRF[v] = true
		}
		if vrf != "" && !isVRF[vrf] {
			http.Error(w, "VRF "+vrf+" does not exist", http.StatusNotFound)
			return
		}
		all, err := socketsFn()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out := []SocketEntry{}
		for _, e := range all {
			if isVRF[e.Device] {
				e.VRF = e.Device
			}
			if vrf == "" || e.VRF == vrf {
				out = append(out, e)
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Proto != out[j].Proto {
				return out[i].Proto < out[j].Proto
			}
			return out[i].Local < out[j].Local
		})
		js(w, out)
	})
}

func (c *cliCtx) showOpenPorts() error {
	var es []SocketEntry
	if err := c.get("/api/diag/sockets", &es); err != nil {
		return err
	}
	fmt.Fprintln(c.out, "Active internet connections (servers and established)")
	tw := c.tab()
	fmt.Fprintln(tw, "Prot\tLocal Address\tForeign Address\tState\tVRF/Device\tProcess")
	for _, e := range es {
		dev := e.Device
		if e.VRF != "" {
			dev = "vrf " + e.VRF
		}
		if dev == "" {
			dev = "-"
		}
		proc := "-"
		if e.Process != "" {
			proc = fmt.Sprintf("%s(%d)", e.Process, e.PID)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Proto, e.Local, e.Remote, e.State, dev, proc)
	}
	return tw.Flush()
}

func openPortsNode() *cliNode {
	run := func(c *cliCtx, _ []string) error { return c.showOpenPorts() }
	return kw("control-plane", "Control plane information",
		kw("host", "Traffic to the router itself",
			kw("open-ports", "TCP and UDP sockets of the router, with VRF and process",
				kw("vrf", "Specify a VRF", inVRF(param("WORD", "VRF name").do(run))...)).do(run)))
}
