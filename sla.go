package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The "ip sla" probes: ICMP echo, TCP connect and HTTP GET (the others are in sla_udp.go). Each binds to the
// source interface, or to the VRF device, so that it uses that table; the
// source address, when given, is bound too.

// slaDevice is the device a probe binds to ("" for none).
func slaDevice(c IPSLAConfig) string {
	if c.SourceInterface != "" {
		return c.SourceInterface
	}
	return c.VRF
}

func runSLAProbe(ctx context.Context, c IPSLAConfig) slaResult {
	switch c.Type {
	case "icmp-echo":
		return icmpEchoProbe(ctx, c)
	case "tcp-connect":
		return tcpConnectProbe(ctx, c)
	case "http-get":
		return httpGetProbe(ctx, c)
	case "udp-echo", "udp-jitter":
		return udpSLAProbe(ctx, c)
	case "icmp-jitter":
		return icmpJitterProbe(ctx, c)
	case "path-echo":
		return pathEchoProbe(ctx, c)
	case "dns":
		return dnsProbe(ctx, c)
	case slaEthDelay, slaEthLoss:
		return ethernetSLAProbe(ctx, c)
	case "twamp": // twamp_client.go
		return twampProbe(ctx, c)
	case "twamp-light":
		return twampLightProbe(ctx, c)
	}
	return slaResult{code: slaError, err: "unknown operation " + c.Type}
}

// slaFailure maps a network error to a return code.
func slaFailure(ctx context.Context, err error) slaResult {
	var ne net.Error
	if ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() || errors.Is(err, os.ErrDeadlineExceeded) {
		return slaResult{code: slaTimeout, err: err.Error()}
	}
	var oe *net.OpError
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ECONNRESET) || errors.As(err, &oe) && oe.Op == "dial" {
		return slaResult{code: slaNoConnection, err: err.Error()}
	}
	return slaResult{code: slaError, err: err.Error()}
}

func slaDialer(c IPSLAConfig) *net.Dialer {
	d := &net.Dialer{Timeout: c.timeout()}
	d.Control = slaSockControl(c, strings.Contains(c.Target, ":"))
	if c.SourceIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(c.SourceIP)}
	}
	return d
}

func tcpConnectProbe(ctx context.Context, c IPSLAConfig) slaResult {
	start := time.Now()
	conn, err := slaDialer(c).DialContext(ctx, "tcp", net.JoinHostPort(c.Target, strconv.Itoa(c.Port)))
	if err != nil {
		return slaFailure(ctx, err)
	}
	rtt := time.Since(start)
	_ = conn.Close()
	return slaResult{rtt: rtt, code: slaOK}
}

// parseHTTPProbeURL accepts http and https URLs with a host.
func parseHTTPProbeURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("bad url %q: want http://HOST[:PORT]/PATH or https://...", s)
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return nil, fmt.Errorf("bad url %q", s)
	}
	return u, nil
}

// httpGetProbe measures the time to the response headers. A status of 400 or
// more is an "HTTP error"; redirects are not followed.
func httpGetProbe(ctx context.Context, c IPSLAConfig) slaResult {
	d := slaDialer(c)
	tr := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, Proxy: nil,
		TLSHandshakeTimeout: c.timeout(), ResponseHeaderTimeout: c.timeout()}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: c.timeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Target, nil)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	req.Header.Set("User-Agent", "bgprouter-ip-sla")
	start := time.Now()
	resp, err := cl.Do(req)
	if err != nil {
		return slaFailure(ctx, err)
	}
	rtt := time.Since(start)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return slaResult{rtt: rtt, code: slaHTTPError, err: resp.Status}
	}
	return slaResult{rtt: rtt, code: slaOK}
}

// ---------------------------------------------------------------- ICMP echo

const (
	icmpEchoRequest4 = 8
	icmpEchoReply4   = 0
	icmpEchoRequest6 = 128
	icmpEchoReply6   = 129
)

// icmpEcho builds an echo request; the IPv6 checksum is left to the kernel.
func icmpEcho(v6 bool, id, seq uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	b[0] = icmpEchoRequest4
	if v6 {
		b[0] = icmpEchoRequest6
	}
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	b = append(b, payload...)
	if !v6 {
		binary.BigEndian.PutUint16(b[2:], inetChecksum(b))
	}
	return b
}

func inetChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// isEchoReply reports whether b (an ICMP message, without the IP header) answers id/seq.
func isEchoReply(b []byte, v6 bool, id, seq uint16) bool {
	want := byte(icmpEchoReply4)
	if v6 {
		want = icmpEchoReply6
	}
	return len(b) >= 8 && b[0] == want && b[1] == 0 &&
		binary.BigEndian.Uint16(b[4:]) == id && binary.BigEndian.Uint16(b[6:]) == seq
}

func icmpEchoProbe(ctx context.Context, c IPSLAConfig) slaResult {
	dst, err := netip.ParseAddr(c.Target)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	v6 := dst.Is6() && !dst.Is4In6()
	network, laddr := "ip4:icmp", "0.0.0.0"
	if v6 {
		network, laddr = "ip6:ipv6-icmp", "::"
	}
	if c.SourceIP != "" {
		laddr = c.SourceIP
	}
	lc := net.ListenConfig{Control: slaSockControl(c, v6)}
	pc, err := lc.ListenPacket(ctx, network, laddr)
	if err != nil {
		return slaResult{code: slaError, err: err.Error()}
	}
	defer pc.Close()
	deadline := time.Now().Add(c.timeout())
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = pc.SetDeadline(deadline)
	id, seq := uint16(rand.N(65536)), uint16(rand.N(65536))
	payload := []byte("bgprouter ip sla probe..........") // 32 bytes, as IOS sends 28 by default
	if c.RequestSize != 0 {
		payload = slaPattern(c.RequestSize)
	}
	start := time.Now()
	if _, err := pc.WriteTo(icmpEcho(v6, id, seq, payload), &net.IPAddr{IP: dst.AsSlice()}); err != nil {
		return slaFailure(ctx, err)
	}
	buf := make([]byte, slaMaxSize+8)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return slaFailure(ctx, err)
		}
		ip, ok := from.(*net.IPAddr)
		if !ok {
			continue
		}
		src, _ := netip.AddrFromSlice(ip.IP)
		if src.Unmap() != dst.Unmap() {
			continue
		}
		if isEchoReply(buf[:n], v6, id, seq) {
			if c.VerifyData && !bytes.Equal(buf[8:n], payload) {
				return slaResult{rtt: time.Since(start), code: slaVerifyError, err: "the answer's data differs from what was sent"}
			}
			return slaResult{rtt: time.Since(start), code: slaOK}
		}
	}
}

// linkOperUp reports whether a link exists and its line protocol is up.
func linkOperUp(name string) (exists, up bool) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return false, false
	}
	return true, ifc.Flags&net.FlagUp != 0 && ifc.Flags&net.FlagRunning != 0
}
