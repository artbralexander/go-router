//go:build linux

package main

// The kernel side of flow export (flow.go): conntrack accounting, the nftables
// table that labels connections by interface, the ctnetlink event socket and the
// periodic dump.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"time"
)

const (
	flowTable        = "bgprouter_flow"
	ctaLabels        = 22
	nfnlgrpCTNew     = 1
	nfnlgrpCTDestroy = 3
)

// flowScript is table inet bgprouter_flow for the interfaces in slot order.
func flowScript(slots []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", flowTable, flowTable)
	if len(slots) == 0 {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n", flowTable)
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority mangle + 5; policy accept;\n")
	for i, n := range slots {
		fmt.Fprintf(&b, "\t\tct state new iifname %s ct label set %d\n", nftQuote(n), 2*i)
	}
	b.WriteString("\t}\n\tchain post {\n\t\ttype filter hook postrouting priority mangle + 5; policy accept;\n")
	for i, n := range slots {
		fmt.Fprintf(&b, "\t\tct state new oifname %s ct label set %d\n", nftQuote(n), 2*i+1)
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// flowLabels reads CTA_LABELS from a ctnetlink message.
func flowLabels(msg []byte) []byte {
	if len(msg) < 4 {
		return nil
	}
	return parseAttrs(msg[4:])[ctaLabels]
}

// flowKernel is the running kernel side.
type flowKernel struct {
	acctSaved string
}

// startFlowKernel turns accounting on and loads the labelling rules.
func startFlowKernel(slots []string) (*flowKernel, error) {
	k := &flowKernel{}
	if v, err := readSysctl("net/netfilter/nf_conntrack_acct"); err == nil {
		k.acctSaved = v
		if v != "1" {
			if err := writeSysctl("net/netfilter/nf_conntrack_acct", "1"); err != nil {
				slog.Warn("flow export: cannot enable conntrack accounting: records carry no byte or packet counts", "err", err)
			}
		}
	} else {
		slog.Warn("flow export: no connection tracking in this kernel (nf_conntrack)", "err", err)
	}
	if err := applyFirewall(flowScript(slots)); err != nil {
		return k, fmt.Errorf("flow export: %w", err)
	}
	return k, nil
}

func (k *flowKernel) update(slots []string) error { return applyFirewall(flowScript(slots)) }

func (k *flowKernel) stop() {
	if err := applyFirewall(flowScript(nil)); err != nil {
		slog.Warn("flow export: cannot remove table inet "+flowTable, "err", err)
	}
	if k.acctSaved != "" && k.acctSaved != "1" {
		_ = writeSysctl("net/netfilter/nf_conntrack_acct", k.acctSaved)
	}
}

func flowAccounting() bool {
	v, err := readSysctl("net/netfilter/nf_conntrack_acct")
	return err == nil && v == "1"
}

// runFlowEvents feeds conntrack events to the engine until ctx ends.
func runFlowEvents(ctx context.Context, g *flowEngine) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return fmt.Errorf("flow export: ctnetlink socket: %w", err)
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, 33 /* SO_RCVBUFFORCE */, 8<<20)
	groups := uint32(1<<(nfnlgrpCTNew-1) | 1<<(nfnlgrpCTDestroy-1))
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		syscall.Close(fd)
		return fmt.Errorf("flow export: ctnetlink bind: %w", err)
	}
	s, err := newSockFD(fd)
	if err != nil {
		return err
	}
	defer s.Close()
	defer context.AfterFunc(ctx, func() { s.Close() })()
	buf := make([]byte, 1<<16)
	for {
		n, _, err := s.recvfrom(buf)
		if err == syscall.ENOBUFS {
			continue // the next dump catches up
		}
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("flow export: %w", err)
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		now := time.Now()
		for _, m := range msgs {
			e, err := parseCTEntry(m.Data)
			if err != nil {
				continue
			}
			g.onEvent(e, flowLabels(m.Data), m.Header.Type == ctMsgDelete, now)
		}
	}
}

// flowDumpKernel lists the connections with their labels.
func flowDumpKernel() ([]ctLabeled, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var out []ctLabeled
	for _, fam := range []byte{syscall.AF_INET, syscall.AF_INET6} {
		msgs, err := s.dump(ctMsgGet, []byte{fam, 0, 0, 0})
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if e, err := parseCTEntry(m.Data); err == nil {
				out = append(out, ctLabeled{e, flowLabels(m.Data)})
			}
		}
	}
	return out, nil
}

// flowSockControl binds the exporter's socket to a VRF and sets its DSCP.
func flowSockControl(vrf string, dscp int, v6 bool) func(network, address string, c syscall.RawConn) error {
	bind := bindToDevice(vrf)
	return func(network, address string, c syscall.RawConn) error {
		if vrf != "" {
			if err := bind(network, address, c); err != nil {
				return err
			}
		}
		if dscp == 0 {
			return nil
		}
		var serr error
		err := c.Control(func(fd uintptr) {
			if v6 {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, dscp<<2)
			} else {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, dscp<<2)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}
