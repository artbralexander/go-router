package main

// "test tcp HOST PORT": a TCP connection from the router, in a VRF, from a chosen
// source; reports the connect time and the first line the server sends, if any.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
	"unicode"
)

type tcpTestReq struct {
	diagTarget
	Port    int `json:"port"`
	Timeout int `json:"timeout,omitempty"` // seconds, default 5
}

type tcpTestResult struct {
	Dest      string `json:"dest"`
	Addr      string `json:"addr"`
	Port      int    `json:"port"`
	VRF       string `json:"vrf,omitempty"`
	Connected bool   `json:"connected"`
	Local     string `json:"local,omitempty"`
	ConnectUs int64  `json:"connect_us,omitempty"`
	Banner    string `json:"banner,omitempty"`
	Result    string `json:"result"` // open, refused, timeout, unreachable, error
	Error     string `json:"error,omitempty"`
}

// dialTCPTest is replaced in tests.
var dialTCPTest = func(ctx context.Context, o diagSockOpts, dst netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: diagControl(o)}
	if o.Src.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(o.Src, 0))
	}
	d.SetMultipathTCP(false)
	network := "tcp4"
	if o.V6 {
		network = "tcp6"
	}
	return d.DialContext(ctx, network, dst.String())
}

func runTCPTest(ctx context.Context, env diagEnv, t tcpTestReq) (tcpTestResult, error) {
	if t.Port < 1 || t.Port > 65535 {
		return tcpTestResult{}, errors.New("port must be 1-65535")
	}
	if t.Timeout == 0 {
		t.Timeout = 5
	}
	if t.Timeout < 1 || t.Timeout > 300 {
		return tcpTestResult{}, errors.New("timeout must be 1-300 seconds")
	}
	r, err := env.resolve(ctx, t.diagTarget)
	if err != nil {
		return tcpTestResult{}, err
	}
	res := tcpTestResult{Dest: t.Dest, Addr: r.Dst.String(), Port: t.Port, VRF: t.VRF}
	timeout := time.Duration(t.Timeout) * time.Second
	began := time.Now()
	conn, err := dialTCPTest(ctx, diagSockOpts{V6: r.V6, Device: r.Device, Src: r.Src}, netip.AddrPortFrom(r.Dst, uint16(t.Port)), timeout)
	if err != nil {
		res.Result, res.Error = tcpFailure(err)
		return res, nil
	}
	defer conn.Close()
	res.Connected, res.Result = true, "open"
	res.ConnectUs = max(time.Since(began).Microseconds(), 1)
	res.Local = conn.LocalAddr().String()
	// many services greet first (SSH, SMTP, FTP); wait briefly for that
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	res.Banner = cleanBanner(string(buf[:n]))
	return res, nil
}

func tcpFailure(err error) (string, string) {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused", "connection refused"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "unreachable", "no route to host"
	case errors.Is(err, syscall.EADDRNOTAVAIL):
		return "error", "the source address is not an address of this router (in this VRF)"
	case errors.Is(err, syscall.ENODEV):
		return "error", "no such VRF or interface in the kernel"
	case errors.As(err, &ne) && ne.Timeout(), errors.Is(err, context.DeadlineExceeded):
		return "timeout", "no answer (filtered, or the host is down)"
	case errors.Is(err, context.Canceled):
		return "error", "aborted"
	}
	return "error", err.Error()
}

// cleanBanner keeps the first line of what the server sent, printable characters only.
func cleanBanner(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			return '.'
		}
		return r
	}, s)
}

func formatTCPTest(r tcpTestResult) string {
	var sb strings.Builder
	dest := r.Addr
	if r.Dest != r.Addr && r.Dest != "" {
		dest = fmt.Sprintf("%s (%s)", r.Dest, r.Addr)
	}
	fmt.Fprintf(&sb, "Trying %s, port %d", dest, r.Port)
	if r.VRF != "" {
		fmt.Fprintf(&sb, " in VRF %s", r.VRF)
	}
	sb.WriteString(" ...\n")
	if !r.Connected {
		what := map[string]string{"refused": "refused by remote host", "timeout": "timed out"}[r.Result]
		if what == "" {
			what = "failed"
		}
		fmt.Fprintf(&sb, "%% Connection %s: %s\n", what, r.Error)
		return sb.String()
	}
	fmt.Fprintf(&sb, "Open: connected from %s in %s ms\n", r.Local, msec(r.ConnectUs))
	if r.Banner != "" {
		fmt.Fprintf(&sb, "Banner: %s\n", r.Banner)
	}
	sb.WriteString("[Connection closed]\n")
	return sb.String()
}
