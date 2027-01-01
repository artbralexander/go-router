package main

// CLI of the diagnostics area (docs/diagnostics.md): ping, traceroute, mtr, test tcp.
// The commands run in the daemon (diag_api.go); the CLI streams the answers, prints
// them the IOS way and cancels the request on Ctrl-C.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
)

// diagOpt is one option of a diagnostic command; value is nil for a flag.
type diagOpt struct {
	word, help string
	value      *cliNode // a parameter template: word and help are copied
}

// diagOptions builds the options that may follow a command, in any order: each level
// offers every option and leads to the next level. Levels are shared, so the grammar
// stays small; the handler reads the options back from the command line.
func diagOptions(depth int, opts []diagOpt, run func(*cliCtx, []string) error) []*cliNode {
	if depth == 0 {
		return nil
	}
	next := diagOptions(depth-1, opts, run)
	var out []*cliNode
	for _, o := range opts {
		k := kw(o.word, o.help)
		if o.value == nil {
			k.children = next
			k.do(run)
		} else {
			// a chain of values ("ttl MIN MAX"): only the last leads on
			var first, prev *cliNode
			for t := o.value; t != nil; {
				v := &cliNode{word: t.word, param: true, help: t.help, interfaceArg: t.interfaceArg}
				if first == nil {
					first = v
				} else {
					prev.children = []*cliNode{v}
				}
				prev = v
				if len(t.children) == 0 {
					break
				}
				t = t.children[0]
			}
			prev.children = next
			prev.do(run)
			k.children = []*cliNode{first}
		}
		out = append(out, k)
	}
	return out
}

func srcOpt() diagOpt {
	v := param("WORD", "Source address, or an interface whose address is used")
	v.interfaceArg = true
	return diagOpt{"source", "Specify source address or name", v}
}

var pingOpts = []diagOpt{
	{"repeat", "Specify repeat count", param("<1-2147483647>", "Repeat count")},
	{"size", "Specify datagram size", param("<36-18024>", "Datagram size (bytes, with the IP header)")},
	{"timeout", "Specify timeout interval", param("<0-3600>", "Timeout in seconds")},
	{"interval", "Specify the minimum time between probes", param("<0-3600000>", "Interval in milliseconds")},
	srcOpt(),
	{"df-bit", "Enable do not fragment bit in IP header", nil},
	{"ttl", "Specify the time to live (hop limit)", param("<1-255>", "TTL")},
	{"tos", "Specify type of service (traffic class)", param("<0-255>", "Type of service value")},
	{"data", "Specify data pattern", param("WORD", "Data pattern, 16 bits in hexadecimal (default ABCD)")},
}

var traceOpts = []diagOpt{
	srcOpt(),
	{"probe", "Number of probes per hop", param("<1-10>", "Probe count")},
	{"ttl", "Minimum and maximum time to live", param("<1-255>", "Minimum time to live", param("<1-255>", "Maximum time to live"))},
	{"port", "First UDP destination port", param("<1-65535>", "Port number")},
	{"timeout", "Time to wait for an answer", param("<1-3600>", "Timeout in seconds")},
	{"numeric", "Display numeric addresses only", nil},
	{"protocol", "Probe protocol (default udp)", param("WORD", "udp or icmp")},
}

var mtrOpts = []diagOpt{
	srcOpt(),
	{"count", "Number of rounds", param("<1-10000>", "Rounds (default 10)")},
	{"interval", "Time between rounds", param("<100-60000>", "Milliseconds (default 1000)")},
	{"max-ttl", "Maximum number of hops", param("<1-255>", "Maximum time to live (default 30)")},
	{"timeout", "Time to wait for a round's answers", param("<1-60>", "Seconds (default 2)")},
	{"size", "Datagram size", param("<48-9000>", "Bytes (default 64)")},
	{"numeric", "Display numeric addresses only", nil},
}

var tcpOpts = []diagOpt{
	srcOpt(),
	{"timeout", "Connection timeout", param("<1-300>", "Seconds (default 5)")},
}

// diagCommand builds "CMD [vrf NAME] [ip|ipv6] DEST [options]" (tcp: DEST PORT).
func diagCommand(word, help string, opts []diagOpt, run func(c *cliCtx, w []string) error, bare func(c *cliCtx, vrf string) error, withPort bool) *cliNode {
	h := func(c *cliCtx, _ []string) error {
		_, canon, _, err := parseCanon(cliTree(), c.line, false)
		if err != nil {
			return err
		}
		i := slices.Index(canon, word) // after "ping", or "test tcp"
		return run(c, canon[i+1:])
	}
	dest := func() *cliNode {
		d := param("WORD", "Destination address or host name")
		tail := diagOptions(len(opts)+1, opts, h)
		if withPort {
			d.children = []*cliNode{param("<1-65535>", "Port number", tail...).do(h)}
		} else {
			d.children = tail
			d.do(h)
		}
		return d
	}
	fams := func() []*cliNode {
		return []*cliNode{
			kw("ip", "IPv4", dest()),
			kw("ipv6", "IPv6", dest()),
			dest(),
		}
	}
	n := kw(word, help, append(fams(), kw("vrf", "VRF name", param("WORD", "VRF name", fams()...)))...)
	if bare != nil {
		n.do(func(c *cliCtx, _ []string) error { return bare(c, "") })
		vrfName := n.children[len(n.children)-1].children[0]
		vrfName.do(func(c *cliCtx, a []string) error { return bare(c, a[0]) })
	}
	return n
}

// diagWords splits canonical words into the target and the options.
func diagWords(w []string, withPort bool) (t diagTarget, port int, opts []string, err error) {
	if len(w) >= 2 && w[0] == "vrf" {
		t.VRF, w = w[1], w[2:]
	}
	if len(w) > 0 && (w[0] == "ip" || w[0] == "ipv6") {
		t.Family, w = w[0], w[1:]
	}
	if len(w) == 0 {
		return t, 0, nil, errors.New("destination missing")
	}
	t.Dest, w = w[0], w[1:]
	if withPort {
		if len(w) == 0 {
			return t, 0, nil, errors.New("port missing")
		}
		if port, err = strconv.Atoi(w[0]); err != nil {
			return t, 0, nil, fmt.Errorf("bad port %q", w[0])
		}
		w = w[1:]
	}
	return t, port, w, nil
}

// optInts reads "word N" options into the map's targets.
func diagOptValues(opts []string, flags map[string]*bool, ints map[string]*int, strs map[string]*string) error {
	seen := map[string]bool{}
	for i := 0; i < len(opts); i++ {
		o := opts[i]
		if seen[o] {
			return fmt.Errorf("%s given twice", o)
		}
		seen[o] = true
		if f, ok := flags[o]; ok {
			*f = true
			continue
		}
		if i+1 >= len(opts) {
			return fmt.Errorf("%s needs a value", o)
		}
		v := opts[i+1]
		i++
		if p, ok := ints[o]; ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("bad %s %q", o, v)
			}
			*p = n
			continue
		}
		if p, ok := strs[o]; ok {
			*p = v
			continue
		}
		return fmt.Errorf("unknown option %s", o)
	}
	return nil
}

// ---------------------------------------------------------------- streaming

// diagCall posts body to a streaming endpoint and calls each per line. Ctrl-C
// cancels the request; it then returns errDiagAborted.
func (c *cliCtx) diagCall(path string, body any, each func([]byte) error) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			cancel()
		case <-c.interrupted(): // cli_host.go
			cancel()
		case <-ctx.Done():
		}
	}()
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	cl, base := c.client(0)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errDiagAborted
		}
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var sb strings.Builder
		_, _ = bufio.NewReader(resp.Body).WriteTo(&sb)
		return errors.New(strings.TrimSpace(sb.String()))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e struct {
			Type, Error string
		}
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Type == "error" {
			return errors.New(e.Error)
		}
		if err := each(sc.Bytes()); err != nil {
			return err
		}
	}
	if ctx.Err() != nil {
		return errDiagAborted
	}
	return nil
}

var errDiagAborted = errors.New("aborted")

// ---------------------------------------------------------------- ping

func (c *cliCtx) ping(w []string) error {
	t, _, opts, err := diagWords(w, false)
	if err != nil {
		return err
	}
	p := pingReq{diagTarget: t}
	timeout := -1
	err = diagOptValues(opts, map[string]*bool{"df-bit": &p.DF},
		map[string]*int{"repeat": &p.Repeat, "size": &p.Size, "timeout": &timeout, "interval": &p.Interval, "ttl": &p.TTL, "tos": &p.TOS},
		map[string]*string{"source": &p.Source, "data": &p.Data})
	if err != nil {
		return err
	}
	if timeout >= 0 {
		p.Timeout = &timeout
	}
	return c.runPingReq(p)
}

func (c *cliCtx) runPingReq(p pingReq) error {
	var sent, got int
	var minUs, maxUs, sumUs int64
	col := 0
	var done *pingEvent
	err := c.diagCall("/api/diag/ping", p, func(b []byte) error {
		var ev pingEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			return err
		}
		switch ev.Type {
		case "start":
			fmt.Fprint(c.out, pingHeader(ev))
		case "probe":
			if col == 70 {
				fmt.Fprintln(c.out)
				col = 0
			}
			fmt.Fprint(c.out, ev.Code)
			col++
			sent++
			if ev.Code == "!" {
				got++
				sumUs += ev.RTTus
				if got == 1 || ev.RTTus < minUs {
					minUs = ev.RTTus
				}
				maxUs = max(maxUs, ev.RTTus)
			}
		case "done":
			done = &ev
		}
		return nil
	})
	if col > 0 {
		fmt.Fprintln(c.out)
	}
	if err != nil && !errors.Is(err, errDiagAborted) {
		return err
	}
	if done == nil { // aborted: what arrived so far
		done = &pingEvent{Sent: sent, Received: got, MinUs: minUs, MaxUs: maxUs}
		if got > 0 {
			done.AvgUs = sumUs / int64(got)
		}
	}
	fmt.Fprintln(c.out, pingSummary(*done))
	return nil
}

// extendedPing is "ping" with no destination: IOS's dialogue.
func (c *cliCtx) extendedPing(vrf string) error {
	if c.readLine == nil {
		return errors.New("Incomplete command.")
	}
	ask := func(prompt, def string) (string, error) {
		s, err := c.readLine(prompt)
		if err != nil {
			return "", errors.New("aborted")
		}
		if s = strings.TrimSpace(s); s == "" {
			return def, nil
		}
		return s, nil
	}
	num := func(prompt string, def, lo, hi int) (int, error) {
		s, err := ask(fmt.Sprintf("%s [%d]: ", prompt, def), strconv.Itoa(def))
		if err != nil {
			return 0, err
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("Bad %s", strings.ToLower(prompt))
		}
		return n, nil
	}
	p := pingReq{diagTarget: diagTarget{VRF: vrf}}
	proto, err := ask("Protocol [ip]: ", "ip")
	if err != nil {
		return err
	}
	if proto != "ip" && proto != "ipv6" {
		return fmt.Errorf("Unknown protocol - %q, type \"ping ?\" for help", proto)
	}
	p.Family = proto
	if p.Dest, err = ask("Target IP address: ", ""); err != nil {
		return err
	}
	if p.Dest == "" {
		return errors.New("Bad IP address")
	}
	if p.Repeat, err = num("Repeat count", 5, 1, 2147483647); err != nil {
		return err
	}
	if p.Size, err = num("Datagram size", 100, 36, 18024); err != nil {
		return err
	}
	to, err := num("Timeout in seconds", 2, 0, 3600)
	if err != nil {
		return err
	}
	p.Timeout = &to
	ext, err := ask("Extended commands [n]: ", "n")
	if err != nil {
		return err
	}
	if strings.HasPrefix(strings.ToLower(ext), "y") {
		if p.Source, err = ask("Source address or interface: ", ""); err != nil {
			return err
		}
		p.Source = linuxName(p.Source)
		if p.TOS, err = num("Type of service", 0, 0, 255); err != nil {
			return err
		}
		df, err := ask("Set DF bit in IP header? [no]: ", "no")
		if err != nil {
			return err
		}
		p.DF = strings.HasPrefix(strings.ToLower(df), "y")
		if p.Data, err = ask("Data pattern [0xABCD]: ", ""); err != nil {
			return err
		}
		if p.Interval, err = num("Interval between probes in milliseconds", 0, 0, 3600000); err != nil {
			return err
		}
	}
	return c.runPingReq(p)
}

// ---------------------------------------------------------------- traceroute and mtr

func (c *cliCtx) traceroute(w []string) error {
	t, _, opts, err := diagWords(w, false)
	if err != nil {
		return err
	}
	req := traceReq{diagTarget: t}
	// "ttl MIN MAX" takes two values
	var rest []string
	for i := 0; i < len(opts); i++ {
		if opts[i] == "ttl" {
			if i+2 >= len(opts) {
				return errors.New("ttl needs a minimum and a maximum")
			}
			lo, err1 := strconv.Atoi(opts[i+1])
			hi, err2 := strconv.Atoi(opts[i+2])
			if err1 != nil || err2 != nil {
				return errors.New("ttl needs a minimum and a maximum")
			}
			req.MinTTL, req.MaxTTL = lo, hi
			i += 2
			continue
		}
		rest = append(rest, opts[i])
	}
	err = diagOptValues(rest, map[string]*bool{"numeric": &req.Numeric},
		map[string]*int{"probe": &req.Probes, "port": &req.Port, "timeout": &req.Timeout},
		map[string]*string{"source": &req.Source, "protocol": &req.Protocol})
	if err != nil {
		return err
	}
	var line traceLine
	err = c.diagCall("/api/diag/traceroute", req, func(b []byte) error {
		var ev traceEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			return err
		}
		switch ev.Type {
		case "start":
			fmt.Fprintln(c.out, "Type escape sequence to abort.")
			dest := ev.Addr
			if ev.Dest != ev.Addr {
				dest = fmt.Sprintf("%s (%s)", ev.Dest, ev.Addr)
			}
			fmt.Fprintf(c.out, "Tracing the route to %s\n", dest)
			if ev.VRF != "" {
				fmt.Fprintf(c.out, "VRF info: (vrf in name/id, vrf out name/id) %s\n", ev.VRF)
			}
		case "probe":
			fmt.Fprint(c.out, line.probe(ev))
		}
		return nil
	})
	if line.ttl != 0 {
		fmt.Fprintln(c.out)
	}
	if err != nil && !errors.Is(err, errDiagAborted) {
		return err
	}
	return nil
}

func (c *cliCtx) mtr(w []string) error {
	t, _, opts, err := diagWords(w, false)
	if err != nil {
		return err
	}
	req := mtrReq{diagTarget: t}
	err = diagOptValues(opts, map[string]*bool{"numeric": &req.Numeric},
		map[string]*int{"count": &req.Count, "interval": &req.Interval, "max-ttl": &req.MaxTTL, "timeout": &req.Timeout, "size": &req.Size},
		map[string]*string{"source": &req.Source})
	if err != nil {
		return err
	}
	var last []mtrHop
	dots := 0
	err = c.diagCall("/api/diag/mtr", req, func(b []byte) error {
		var ev mtrEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			return err
		}
		switch ev.Type {
		case "start":
			fmt.Fprintln(c.out, "Type escape sequence to abort.")
			dest := ev.Addr
			if ev.Dest != ev.Addr {
				dest = fmt.Sprintf("%s (%s)", ev.Dest, ev.Addr)
			}
			fmt.Fprintf(c.out, "Tracing the route to %s, %d rounds of ICMP echo:\n", dest, ev.Count)
		case "round":
			fmt.Fprint(c.out, ".")
			dots++
			last = ev.Hops
		case "done":
			last = ev.Hops
		}
		return nil
	})
	if dots > 0 {
		fmt.Fprintln(c.out)
	}
	if err != nil && !errors.Is(err, errDiagAborted) {
		return err
	}
	if len(last) > 0 {
		fmt.Fprint(c.out, mtrTable(last))
	}
	return nil
}

// ---------------------------------------------------------------- test tcp

func (c *cliCtx) testTCP(w []string) error {
	t, port, opts, err := diagWords(w, true)
	if err != nil {
		return err
	}
	req := tcpTestReq{diagTarget: t, Port: port}
	if err := diagOptValues(opts, nil, map[string]*int{"timeout": &req.Timeout}, map[string]*string{"source": &req.Source}); err != nil {
		return err
	}
	var res tcpTestResult
	if err := c.diagCall("/api/diag/tcp", req, func(b []byte) error { return json.Unmarshal(b, &res) }); err != nil {
		return err
	}
	fmt.Fprint(c.out, formatTCPTest(res))
	return nil
}

// diagExecNodes are the exec commands of the diagnostics area.
func diagExecNodes() []*cliNode {
	return append(debugExecNodes(), captureExecNode(),
		diagCommand("ping", "Send echo messages", pingOpts, (*cliCtx).ping, (*cliCtx).extendedPing, false).with(cfmPingNode()),
		diagCommand("traceroute", "Trace route to destination", traceOpts, (*cliCtx).traceroute, nil, false).with(cfmTraceNode()),
		diagCommand("mtr", "Trace the route repeatedly and report loss and latency per hop", mtrOpts, (*cliCtx).mtr, nil, false),
		kw("test", "Test subsystems",
			diagCommand("tcp", "Open a TCP connection to a port", tcpOpts, (*cliCtx).testTCP, nil, true),
			dnssecTestNode(), // dns_dnssec_api.go
			meshTestNode()),  // wgmesh_doctor_run.go
		linkOAMExecNode(),
	)
}

// diagShowNodes are the show commands of the diagnostics area.
func diagShowNodes() []*cliNode {
	return []*cliNode{
		openPortsNode(),
		kw("debugging", "State of each debugging option").do(func(c *cliCtx, _ []string) error { return c.showDebugging() }),
	}
}

// showMACAddress is "show mac address-table address H.H.H": where a MAC address was
// learned (any VLAN).
func (c *cliCtx) showMACAddress(mac string) error {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return fmt.Errorf("bad MAC address %q", mac)
	}
	st, err := c.l2Status()
	if err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Vlan\tMac Address\tType\tPorts")
	n := 0
	for _, m := range st.MACs {
		if x, err := net.ParseMAC(m.MAC); err != nil || !bytes.Equal(x, hw) {
			continue
		}
		typ := map[bool]string{true: "STATIC", false: "DYNAMIC"}[m.Static]
		v := strconv.Itoa(m.VLAN)
		if m.VLAN == 0 {
			v = "-"
		}
		_, a := fmtBID("0." + strings.ReplaceAll(m.MAC, ":", ""))
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", v, a, typ, m.Port)
		n++
	}
	w.Flush()
	fmt.Fprintf(c.out, "Total Mac Addresses for this criterion: %d\n", n)
	return nil
}

func macAddressNode() *cliNode {
	return kw("address", "Address keyword", param("H.H.H", "48 bit MAC address").do(func(c *cliCtx, a []string) error { return c.showMACAddress(a[0]) }))
}
