package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// "show l2tp", "show xconnect all" and "clear l2tp" (l2tp_run.go), in IOS's layout.
// The pseudowires themselves are also in "show l2vpn atom vc" (cli_l2vpn.go).

func l2tpShowNode() *cliNode {
	tunnel := func(all bool) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			return c.withL2VPN(false, func(st *L2VPNStatus) error { return c.showL2TPTunnels(st, all) })
		}
	}
	session := func(all bool) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			return c.withL2VPN(false, func(st *L2VPNStatus) error { return c.showL2TPSessions(st, all) })
		}
	}
	return kw("l2tp", "L2TPv3 control connections and sessions",
		kw("tunnel", "Control connections", kw("all", "With their settings and counters").do(tunnel(true))).do(tunnel(false)),
		kw("session", "Sessions", kw("all", "With cookies, sequencing and counters").do(session(true))).do(session(false)),
	).do(func(c *cliCtx, _ []string) error {
		return c.withL2VPN(false, func(st *L2VPNStatus) error {
			if err := c.showL2TPTunnels(st, false); err != nil {
				return err
			}
			fmt.Fprintln(c.out)
			return c.showL2TPSessions(st, false)
		})
	})
}

func l2tpClearNode() *cliNode {
	return kw("l2tp", "Close L2TPv3 control connections with their sessions; they are opened again",
		kw("all", "Every one").do(func(c *cliCtx, _ []string) error { return c.post("/api/l2tp/clear") }),
		kw("remote", "Those to a peer",
			kw("ip", "By its address", param("A.B.C.D", "Address of the peer").do(func(c *cliCtx, a []string) error {
				return c.post("/api/l2tp/clear?remote=" + url.QueryEscape(a[len(a)-1]))
			}))))
}

func xconnectShowNode() *cliNode {
	run := func(c *cliCtx, _ []string) error {
		return c.withL2VPN(false, func(st *L2VPNStatus) error { return c.showXconnects(st) })
	}
	return kw("xconnect", "Attachment circuits and their pseudowires", kw("all", "Every xconnect").do(run)).do(run)
}

func (c *cliCtx) showXconnects(st *L2VPNStatus) error {
	w := c.tab()
	fmt.Fprintln(w, "ST\tSegment 1\tSegment 2\tReason")
	for _, p := range st.Pseudowires {
		if p.Kind != "xconnect" {
			continue
		}
		encap, _ := pwEncap(p)
		reason := p.Reason
		if p.Up {
			reason = ""
		}
		_, circuit := pwLocalEnd(p)
		fmt.Fprintf(w, "%s\tac %s(%s)\t%s %s:%d\t%s\n", l2UpDown(p.Up), p.Owner, circuit, encap, p.Peer, p.VCID, reason)
	}
	return w.Flush()
}

// pwEncap is a pseudowire's encapsulation for the show commands.
func pwEncap(p L2VPNPWStatus) (name string, l2tp bool) {
	if p.L2TP != nil || p.Encap == "l2tpv3" {
		return "l2tp", true
	}
	return "mpls", false
}

func (c *cliCtx) showL2TPTunnels(st *L2VPNStatus, all bool) error {
	o := c.out
	est := 0
	for _, t := range st.L2TPTunnels {
		if t.State == l2tpStateNames[l2tpUp] {
			est++
		}
	}
	fmt.Fprintf(o, "L2TP control connections: %d, %d established\n", len(st.L2TPTunnels), est)
	if len(st.L2TPTunnels) == 0 {
		return nil
	}
	if !all {
		w := c.tab()
		fmt.Fprintln(w, "LocTunID\tRemTunID\tRemote Name\tState\tRemote Address\tVRF\tSessions\tL2TP Class")
		for _, t := range st.L2TPTunnels {
			state := map[string]string{"established": "est"}[t.State]
			if state == "" {
				state = t.State
			}
			fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%s\t%s\t%d\t%s\n", t.LocalID, t.RemoteID, orDash(t.RemoteName), state, t.Remote, orDash(t.VRF), t.Sessions, orDash(t.Class))
		}
		return w.Flush()
	}
	for _, t := range st.L2TPTunnels {
		fmt.Fprintf(o, "\nTunnel id %d, %s, remote id %d, %d active sessions\n", t.LocalID, t.State, t.RemoteID, t.Sessions)
		fmt.Fprintf(o, "  Local address %s, remote address %s", t.Local, t.Remote)
		if t.VRF != "" {
			fmt.Fprintf(o, ", VRF %s", t.VRF)
		}
		fmt.Fprintln(o)
		if t.Reason != "" {
			fmt.Fprintf(o, "  Reason: %s\n", t.Reason)
		}
		if !t.Since.IsZero() {
			fmt.Fprintf(o, "  State since %s, opened by %s\n", fmtAge(t.Since, c.now()), map[bool]string{true: "this router", false: "the peer"}[t.Initiator])
		}
		fmt.Fprintf(o, "  Remote name %s, vendor %s\n", orDash(t.RemoteName), orDash(t.Vendor))
		hello := "off"
		if t.Hello > 0 {
			hello = strconv.Itoa(t.Hello) + " seconds"
		}
		fmt.Fprintf(o, "  L2TP class %s, digest %s, hidden AVPs %s, hello %s\n", orDash(t.Class), onOff(t.Digest), onOff(t.Hidden), hello)
		fmt.Fprintf(o, "  Ns %d, Nr %d, queued %d, retransmissions %d\n", t.Ns, t.Nr, t.Queued, t.Retransmits)
		fmt.Fprintf(o, "  Half-open from the peer %d, refused %d, failed authentication %d\n", t.Pending, t.Refused, t.AuthFailed)
	}
	return nil
}

func (c *cliCtx) showL2TPSessions(st *L2VPNStatus, all bool) error {
	o := c.out
	var ps []L2VPNPWStatus
	up := 0
	for _, p := range st.Pseudowires {
		if p.L2TP != nil {
			ps = append(ps, p)
			if p.Up {
				up++
			}
		}
	}
	fmt.Fprintf(o, "L2TP sessions: %d, %d up\n", len(ps), up)
	if len(ps) == 0 {
		return nil
	}
	if !all {
		w := c.tab()
		fmt.Fprintln(w, "LocID\tRemID\tPeer\tVcid, Circuit\tState")
		for _, p := range ps {
			intf, _ := pwLocalEnd(p)
			fmt.Fprintf(w, "%d\t%d\t%s\t%d, %s\t%s\n", p.L2TP.LocalSession, p.L2TP.RemoteSession, p.Peer, p.VCID, intf, l2UpDown(p.Up))
		}
		return w.Flush()
	}
	for _, p := range ps {
		fmt.Fprintln(o)
		c.pwDetail(p)
	}
	return nil
}

// pwL2TPDetail is the part of "show l2vpn atom vc detail" that L2TPv3 has instead of
// labels.
func pwL2TPDetail(o io.Writer, x *L2TPSessionStatus) {
	fmt.Fprintf(o, "    Local address: %s", orDash(x.Local))
	if x.VRF != "" {
		fmt.Fprintf(o, ", VRF %s", x.VRF)
	}
	fmt.Fprintf(o, "\n    Session ID: local %d, remote %d\n", x.LocalSession, x.RemoteSession)
	fmt.Fprintf(o, "    Cookie: local %d bytes, remote %d bytes\n", x.LocalCookieSize, x.RemoteCookieSize)
	seq := "off"
	switch {
	case x.SeqTx && x.SeqRx:
		seq = "transmit and receive"
	case x.SeqTx:
		seq = "transmit"
	case x.SeqRx:
		seq = "receive"
	}
	fmt.Fprintf(o, "    L2-specific sublayer: %s, sequencing: %s\n", onOff(x.Sublayer), seq)
	tos, ttl := "0", "default"
	if x.TOS != 0 {
		tos = strconv.Itoa(x.TOS)
	}
	if x.TTL != 0 {
		ttl = strconv.Itoa(x.TTL)
	}
	fmt.Fprintf(o, "    Outer IP: tos %s, ttl %s, DF bit %s\n", tos, ttl, onOff(x.DF))
	if x.Established {
		fmt.Fprintf(o, "    Remote circuit: %s\n", strings.ToLower(l2UpDown(x.RemoteCircuitUp)))
	}
}

// l2tpAPI registers "clear l2tp". The state is in GET /api/l2vpn.
func (r *Router) l2tpAPI(mux *apiMux) {
	mux.HandleFunc("POST /api/l2tp/clear", func(w http.ResponseWriter, q *http.Request) {
		if r.l2vpn == nil {
			http.Error(w, "l2vpn not configured", 404)
			return
		}
		var peer netip.Addr
		if s := q.URL.Query().Get("remote"); s != "" {
			var err error
			if peer, err = netip.ParseAddr(s); err != nil {
				http.Error(w, "remote: not an address", 400)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": r.l2vpn.l2tp.eng.Reset(peer, time.Now())})
	})
}
