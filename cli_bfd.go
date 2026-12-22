package main

import (
	"cmp"
	"fmt"
	"strings"
	"time"
)

// show bfd peers [brief|counters], show bfd peer ADDRESS (FRR layout)

func (c *cliCtx) bfdStatus() (BFDStatus, error) {
	var st BFDStatus
	err := c.get("/api/bfd", &st)
	return st, err
}

func bfdLower(s string) string {
	switch s {
	case "Up":
		return "up"
	case "Down":
		return "down"
	case "Init":
		return "init"
	}
	return "shutdown"
}

func bfdDiagShort(d string) string {
	if d == "No Diagnostic" {
		return "ok"
	}
	return strings.ToLower(d)
}

func bfdDur(sec int64) string {
	d := time.Duration(sec) * time.Second
	var parts []string
	if v := int(d.Hours()) / 24; v > 0 {
		parts = append(parts, fmt.Sprintf("%d day(s)", v))
	}
	if v := int(d.Hours()) % 24; v > 0 {
		parts = append(parts, fmt.Sprintf("%d hour(s)", v))
	}
	if v := int(d.Minutes()) % 60; v > 0 {
		parts = append(parts, fmt.Sprintf("%d minute(s)", v))
	}
	parts = append(parts, fmt.Sprintf("%d second(s)", int(d.Seconds())%60))
	return strings.Join(parts, ", ")
}

func (c *cliCtx) showBFDPeers(only string) error {
	st, err := c.bfdStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "BFD Peers:")
	n := 0
	for _, p := range st.Peers {
		if only != "" && p.Peer != only {
			continue
		}
		n++
		line := "\tpeer " + p.Peer
		if p.Multihop {
			line += " multihop"
		}
		if p.Local != "" {
			line += " local-address " + p.Local
		}
		line += " vrf " + cmp.Or(p.VRF, "default")
		if p.Interface != "" {
			line += " interface " + p.Interface
		}
		fmt.Fprintln(c.out, line)
		if p.Description != "" {
			fmt.Fprintf(c.out, "\t\tLabel: %s\n", p.Description)
		}
		fmt.Fprintf(c.out, "\t\tID: %d\n\t\tRemote ID: %d\n", p.LocalDisc, p.RemoteDisc)
		if p.Passive {
			fmt.Fprintln(c.out, "\t\tPassive mode")
		} else {
			fmt.Fprintln(c.out, "\t\tActive mode")
		}
		fmt.Fprintf(c.out, "\t\tStatus: %s\n", bfdLower(p.State))
		if p.State == "Up" {
			fmt.Fprintf(c.out, "\t\tUptime: %s\n", bfdDur(p.UptimeSec))
		} else {
			fmt.Fprintf(c.out, "\t\tDowntime: %s\n", "-")
		}
		fmt.Fprintf(c.out, "\t\tDiagnostics: %s\n\t\tRemote diagnostics: %s\n", bfdDiagShort(p.Diag), bfdDiagShort(p.RemoteDiag))
		typ := "configured"
		if p.Clients > 0 && p.Description == "" {
			typ = "dynamic"
		}
		fmt.Fprintf(c.out, "\t\tPeer Type: %s\n", typ)
		echoLocalRx, echoLocalTx, echoRemote := "disabled", "disabled", "disabled"
		if p.EchoMode {
			echoLocalRx, echoLocalTx = fmt.Sprintf("%gms", p.EchoRxMs), fmt.Sprintf("%gms", p.EchoTxMs)
		}
		if p.RemoteEchoRxMs > 0 {
			echoRemote = fmt.Sprintf("%gms", p.RemoteEchoRxMs)
		}
		fmt.Fprintf(c.out, "\t\tLocal timers:\n\t\t\tDetect-multiplier: %d\n\t\t\tReceive interval: %gms\n\t\t\tTransmission interval: %gms\n\t\t\tEcho receive interval: %s\n\t\t\tEcho transmission interval: %s\n",
			p.DetectMult, p.RxMs, p.TxMs, echoLocalRx, echoLocalTx)
		fmt.Fprintf(c.out, "\t\tRemote timers:\n\t\t\tDetect-multiplier: %d\n\t\t\tReceive interval: %gms\n\t\t\tTransmission interval: %gms\n\t\t\tEcho receive interval: %s\n",
			p.RemoteMult, p.RemoteRxMs, p.RemoteTxMs, echoRemote)
		if p.EchoActive {
			fmt.Fprintf(c.out, "\t\tEcho function: active (%d sent, %d returned)\n", p.EchoSent, p.EchoReceived)
		}
		if p.PeerDemand {
			fmt.Fprintln(c.out, "\t\tDemand mode: requested by the peer")
		}
		fmt.Fprintln(c.out)
	}
	if only != "" && n == 0 {
		fmt.Fprintf(c.out, "%% No BFD peer %s\n", only)
	}
	return nil
}

func (c *cliCtx) showBFDBrief() error {
	st, err := c.bfdStatus()
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Session count: %d\n", len(st.Peers))
	w := c.tab()
	fmt.Fprintln(w, "SessionId\tLocalAddress\tPeerAddress\tStatus\tVRF")
	fmt.Fprintln(w, "=========\t============\t===========\t======\t===")
	for _, p := range st.Peers {
		l := p.Local
		if l == "" {
			l = "*"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", p.LocalDisc, l, p.Peer, bfdLower(p.State), cmp.Or(p.VRF, "default"))
	}
	return w.Flush()
}

func (c *cliCtx) showBFDCounters() error {
	st, err := c.bfdStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "BFD Peers:")
	for _, p := range st.Peers {
		line := "\tpeer " + p.Peer
		if p.VRF != "" {
			line += " vrf " + p.VRF
		}
		if p.Interface != "" {
			line += " interface " + p.Interface
		}
		fmt.Fprintln(c.out, line)
		fmt.Fprintf(c.out, "\t\tControl packet input: %d packets\n\t\tControl packet output: %d packets\n", p.RxPackets, p.TxPackets)
		fmt.Fprintf(c.out, "\t\tSession up events: %d\n\t\tSession down events: %d\n", p.UpCount, p.DownCount)
		fmt.Fprintln(c.out)
	}
	return nil
}
