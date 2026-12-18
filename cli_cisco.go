package main

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Cisco-style exec commands: detailed interface views, "show ip protocols",
// "show logging", an IOS-format ping and "show tech-support".

// ---------------------------------------------------------------- interfaces

func ciscoMAC(mac string) string {
	hw, err := net.ParseMAC(mac)
	if err != nil || len(hw) != 6 {
		return mac
	}
	return fmt.Sprintf("%02x%02x.%02x%02x.%02x%02x", hw[0], hw[1], hw[2], hw[3], hw[4], hw[5])
}

func (i ifaceView) state() (status, protocol string) {
	switch {
	case !i.Up:
		return "administratively down", "down"
	case i.Oper == "down" || i.Oper == "lowerlayerdown" || i.Oper == "notpresent":
		return "down", "down"
	}
	return "up", "up"
}

// primaryAddr is the first IPv4 address, else the first global IPv6 address.
func (i ifaceView) primaryAddr() string {
	var v6 string
	for _, a := range i.Addrs {
		p, err := netip.ParsePrefix(a)
		switch {
		case err != nil:
		case p.Addr().Is4():
			return a
		case v6 == "" && !p.Addr().IsLinkLocalUnicast():
			v6 = a
		}
	}
	if v6 != "" {
		return v6
	}
	return "unassigned"
}

func (i ifaceView) isLoopback() bool { return strings.HasPrefix(strings.ToLower(i.Name), "lo") }

func (c *cliCtx) interfaces(name string) ([]ifaceView, error) {
	var all []ifaceView
	if err := c.get("/api/interfaces", &all); err != nil {
		return nil, err
	}
	if name == "" {
		return all, nil
	}
	for _, i := range all {
		if strings.EqualFold(i.Name, name) {
			return []ifaceView{i}, nil
		}
	}
	return nil, fmt.Errorf("Invalid interface %q", name)
}

// ifaceDescriptions reads "description" lines from the running configuration.
func (c *cliCtx) ifaceDescriptions() map[string]string {
	text, err := c.getText("/api/config/ios")
	if err != nil {
		return nil
	}
	return interfaceDescriptions(text)
}

func interfaceDescriptions(text string) map[string]string {
	out := map[string]string{}
	cur := ""
	for _, l := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(l, "interface "):
			cur = strings.TrimSpace(strings.TrimPrefix(l, "interface "))
		case l != "" && l[0] != ' ':
			cur = ""
		case cur != "" && strings.HasPrefix(l, " description "):
			out[cur] = strings.TrimSpace(strings.TrimPrefix(l, " description "))
		}
	}
	return out
}

func (c *cliCtx) showInterfaceDetail(name string) error {
	ifs, err := c.interfaces(name)
	if err != nil {
		return err
	}
	desc := c.ifaceDescriptions()
	for _, i := range ifs {
		st, proto := i.state()
		fmt.Fprintf(c.out, "%s is %s, line protocol is %s\n", i.Name, st, proto)
		hw := "Ethernet"
		if i.isLoopback() {
			hw = "Loopback"
		}
		if i.MAC != "" {
			fmt.Fprintf(c.out, "  Hardware is %s, address is %s (bia %s)\n", hw, ciscoMAC(i.MAC), ciscoMAC(i.MAC))
		} else {
			fmt.Fprintf(c.out, "  Hardware is %s\n", hw)
		}
		if d := desc[i.Name]; d != "" {
			fmt.Fprintf(c.out, "  Description: %s\n", d)
		}
		v4 := 0
		for _, a := range i.Addrs {
			if p, err := netip.ParsePrefix(a); err == nil {
				if p.Addr().Is4() && v4 > 0 {
					fmt.Fprintf(c.out, "  Secondary address %s\n", a)
				} else if p.Addr().Is4() {
					v4++
					fmt.Fprintf(c.out, "  Internet address is %s\n", a)
				} else if !p.Addr().IsLinkLocalUnicast() {
					fmt.Fprintf(c.out, "  IPv6 address is %s\n", a)
				}
			}
		}
		fmt.Fprintf(c.out, "  MTU %d bytes\n", i.MTU)
		enc := "ARPA"
		if i.isLoopback() {
			enc = "LOOPBACK"
		}
		fmt.Fprintf(c.out, "  Encapsulation %s\n", enc)
		for _, l := range ifaceDetailLines(i) { // interfaces area (cli_iface.go)
			fmt.Fprintln(c.out, l)
		}
		fmt.Fprintf(c.out, "     %d packets input, %d bytes\n", i.RxPackets, i.RxBytes)
		fmt.Fprintf(c.out, "     %d input errors, %d dropped\n", i.RxErrors, i.RxDropped)
		fmt.Fprintf(c.out, "     %d packets output, %d bytes\n", i.TxPackets, i.TxBytes)
		fmt.Fprintf(c.out, "     %d output errors, %d dropped\n", i.TxErrors, i.TxDropped)
	}
	return nil
}

func (c *cliCtx) showIPInterface(name string) error {
	ifs, err := c.interfaces(name)
	if err != nil {
		return err
	}
	for _, i := range ifs {
		st, proto := i.state()
		fmt.Fprintf(c.out, "%s is %s, line protocol is %s\n", i.Name, st, proto)
		var v4 []string
		for _, a := range i.Addrs {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() {
				v4 = append(v4, a)
			}
		}
		if len(v4) == 0 {
			fmt.Fprintln(c.out, "  Internet protocol processing disabled")
			continue
		}
		fmt.Fprintf(c.out, "  Internet address is %s\n", v4[0])
		for _, a := range v4[1:] {
			fmt.Fprintf(c.out, "  Secondary address %s\n", a)
		}
		fmt.Fprintf(c.out, "  MTU is %d bytes\n", i.MTU)
	}
	return nil
}

func (c *cliCtx) showInterfacesStatus() error {
	ifs, err := c.interfaces("")
	if err != nil {
		return err
	}
	desc := c.ifaceDescriptions()
	w := c.tab()
	fmt.Fprintln(w, "Port\tName\tStatus\tMTU\tIP-Address")
	for _, i := range ifs {
		st := "connected"
		switch s, _ := i.state(); s {
		case "administratively down":
			st = "disabled"
		case "down":
			st = "notconnect"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", i.Name, desc[i.Name], st, i.MTU, i.primaryAddr())
	}
	return w.Flush()
}

func (c *cliCtx) showInterfacesDescription() error {
	ifs, err := c.interfaces("")
	if err != nil {
		return err
	}
	desc := c.ifaceDescriptions()
	w := c.tab()
	fmt.Fprintln(w, "Interface\tStatus\tProtocol\tDescription")
	for _, i := range ifs {
		st, proto := i.state()
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", i.Name, st, proto, desc[i.Name])
	}
	return w.Flush()
}

// ---------------------------------------------------------------- show ip protocols

func (c *cliCtx) showIPProtocols() error {
	var cfg Config
	if err := c.get("/api/config", &cfg); err != nil {
		return err
	}
	return writeIPProtocols(c, &cfg)
}

func writeIPProtocols(c *cliCtx, cfg *Config) error {
	any := false
	out := c.out
	if b := cfg.BGP; b != nil {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"bgp %d\"\n", b.ASN)
		fmt.Fprintf(out, "  Router ID %s\n", cfg.RouterID)
		if b.ConfedID != 0 {
			fmt.Fprintf(out, "  Confederation identifier %d, member ASes %v\n", b.ConfedID, b.ConfedPeers)
		}
		fmt.Fprintf(out, "  Maximum paths: eBGP %d, iBGP %d\n", orInt(b.MaximumPathsEBGP, 1), orInt(b.MaximumPathsIBGP, 1))
		if len(b.Networks) > 0 {
			fmt.Fprintf(out, "  Originating: %s\n", strings.Join(b.Networks, ", "))
		}
		fmt.Fprintln(out, "  Neighbor(s):")
		fmt.Fprintf(out, "    %-24s %s\n", "Address", "AS")
		for _, n := range b.Neighbors {
			fmt.Fprintf(out, "    %-24s %d\n", n.Address, n.RemoteAS)
		}
	}
	if o := cfg.OSPF; o != nil {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"ospf 1\"\n  Router ID %s\n", cfg.RouterID)
		areas := map[string]bool{o.Area: true}
		var ifs []string
		for _, i := range o.Interfaces {
			if i.Area != "" {
				areas[i.Area] = true
			}
			ifs = append(ifs, orStr(i.Name, i.Address))
		}
		fmt.Fprintf(out, "  Number of areas in this router is %d\n", len(areas))
		fmt.Fprintf(out, "  Routing on interfaces: %s\n", strings.Join(ifs, ", "))
		if len(o.Redistribute) > 0 {
			fmt.Fprintf(out, "  Redistributing: %s\n", strings.Join(o.Redistribute, ", "))
		}
	}
	if o := cfg.OSPF6; o != nil {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"ospfv3 1\"\n  Router ID %s\n", cfg.RouterID)
		var ifs []string
		for _, i := range o.Interfaces {
			ifs = append(ifs, i.Name)
		}
		fmt.Fprintf(out, "  Routing on interfaces: %s\n", strings.Join(ifs, ", "))
		if len(o.Redistribute) > 0 {
			fmt.Fprintf(out, "  Redistributing: %s\n", strings.Join(o.Redistribute, ", "))
		}
	}
	if is := cfg.ISIS; is != nil {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"isis\"\n  NET %s\n  Level: %s\n", is.NET, orStr(is.IsType, "level-2-only"))
		if len(is.Redistribute) > 0 {
			fmt.Fprintf(out, "  Redistributing: %s\n", strings.Join(is.Redistribute, ", "))
		}
	}
	if p := cfg.PIM; p != nil {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"pim sparse-mode\"\n  Interfaces: %d, static RPs: %d\n", len(p.Interfaces), len(p.RPs))
	}
	if n := len(cfg.StaticRoutes); n > 0 {
		any = true
		fmt.Fprintf(out, "Routing Protocol is \"static\"\n  %d static routes configured\n", n)
	}
	if !any {
		fmt.Fprintln(out, "No routing protocol is configured")
	}
	return nil
}

// ---------------------------------------------------------------- show logging

func (c *cliCtx) showLogging(n int) error {
	var ls []string
	if err := c.get("/api/logs?n="+strconv.Itoa(n), &ls); err != nil {
		return err
	}
	size := 0
	for _, l := range ls {
		size += len(l) + 1
	}
	fmt.Fprintf(c.out, "Syslog logging: enabled\n    Log Buffer (%d bytes):\n\n", size)
	for _, l := range ls {
		fmt.Fprintln(c.out, l)
	}
	return nil
}

// ---------------------------------------------------------------- show running-config interface

func (c *cliCtx) showRunningInterface(name string) error {
	text, err := c.getText("/api/config/ios")
	if err != nil {
		return err
	}
	labels := []string{name}
	if ifs, err := c.interfaces(name); err == nil && len(ifs) == 1 {
		// the configuration may label an interface by one of its addresses
		labels = append(labels, ifs[0].Name)
		for _, a := range ifs[0].Addrs {
			if p, err := netip.ParsePrefix(a); err == nil {
				labels = append(labels, p.Addr().String())
			}
		}
	}
	block := interfaceBlock(text, labels...)
	if block == "" {
		return fmt.Errorf("Invalid interface %q", name)
	}
	fmt.Fprintf(c.out, "Building configuration...\n\nCurrent configuration : %d bytes\n!\n%send\n", len(block), block)
	return nil
}

// interfaceBlock extracts the "interface NAME" section of an IOS configuration.
func interfaceBlock(text string, names ...string) string {
	var out []string
	in := false
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(l, "interface ") {
			in = false
			lbl := strings.TrimSpace(strings.TrimPrefix(l, "interface "))
			for _, n := range names {
				in = in || strings.EqualFold(lbl, n)
			}
		} else if l != "" && l[0] != ' ' {
			in = false
		}
		if in {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n!\n"
}

// ---------------------------------------------------------------- ping

type pingOpts struct {
	Dest    string
	VRF     string
	Repeat  int
	Size    int // IP datagram size, as IOS counts it
	Timeout int // seconds
	Source  string
	DF      bool
}

var pingOptNames = []string{"repeat", "size", "timeout", "source", "df-bit"}

// parsePing reads "DEST [repeat N] [size N] [timeout N] [source ADDR|IFACE] [df-bit]".
func parsePing(line string) (*pingOpts, error) {
	f := strings.Fields(line)
	p := &pingOpts{Repeat: 5, Size: 100, Timeout: 2}
	if len(f) > 0 && (f[0] == "ip" || f[0] == "ipv6") {
		f = f[1:]
	}
	if len(f) == 0 {
		return nil, fmt.Errorf("Incomplete command.")
	}
	p.Dest = f[0]
	f = f[1:]
	for len(f) > 0 {
		var opt string
		for _, n := range pingOptNames {
			if strings.HasPrefix(n, strings.ToLower(f[0])) {
				if opt != "" {
					return nil, fmt.Errorf("Ambiguous command: %q", f[0])
				}
				opt = n
			}
		}
		if opt == "" {
			return nil, fmt.Errorf("Invalid input detected at '%s'", f[0])
		}
		if opt == "df-bit" {
			p.DF = true
			f = f[1:]
			continue
		}
		if len(f) < 2 {
			return nil, fmt.Errorf("Incomplete command.")
		}
		val := f[1]
		f = f[2:]
		if opt == "source" {
			p.Source = val
			continue
		}
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("Invalid %s %q", opt, val)
		}
		switch opt {
		case "repeat":
			if n > 100000 {
				return nil, fmt.Errorf("repeat count must be 1-100000")
			}
			p.Repeat = n
		case "size":
			if n < 28 || n > 18024 {
				return nil, fmt.Errorf("size must be 28-18024")
			}
			p.Size = n
		case "timeout":
			if n > 3600 {
				return nil, fmt.Errorf("timeout must be 1-3600")
			}
			p.Timeout = n
		}
	}
	return p, nil
}

// args builds the iputils/busybox ping command line.
func (p *pingOpts) args() []string {
	var a []string
	if p.VRF != "" {
		a = append(a, "ip", "vrf", "exec", p.VRF)
	}
	a = append(a, "ping")
	if strings.Contains(p.Dest, ":") {
		a = append(a, "-6")
	}
	payload := p.Size - 28
	if strings.Contains(p.Dest, ":") {
		payload = p.Size - 48
	}
	a = append(a, "-c", strconv.Itoa(p.Repeat), "-W", strconv.Itoa(p.Timeout), "-s", strconv.Itoa(max(payload, 0)))
	if p.Source != "" {
		a = append(a, "-I", p.Source)
	}
	if p.DF {
		a = append(a, "-M", "do")
	}
	return append(a, p.Dest)
}

var (
	pingSeqRE   = regexp.MustCompile(`(?:icmp_)?seq[=:](\d+)`)
	pingSentRE  = regexp.MustCompile(`(\d+) packets transmitted, (\d+) (?:packets )?received`)
	pingRTTRE   = regexp.MustCompile(`min/avg/max(?:/mdev)? = ([\d.]+)/([\d.]+)/([\d.]+)`)
	pingBadRE   = regexp.MustCompile(`(?i)unreachable|bad address|unknown host|name or service not known|network is unreachable`)
	pingUnparse = fmt.Errorf("could not run ping")
)

// formatPing turns ping's output into IOS's "!!!!!" form.
func formatPing(p *pingOpts, output string) string {
	var sb strings.Builder
	sb.WriteString("Type escape sequence to abort.\n")
	fmt.Fprintf(&sb, "Sending %d, %d-byte ICMP Echos to %s, timeout is %d seconds:\n", p.Repeat, p.Size, p.Dest, p.Timeout)
	got := map[int]bool{}
	base := -1
	for _, m := range pingSeqRE.FindAllStringSubmatch(output, -1) {
		n, _ := strconv.Atoi(m[1])
		if base < 0 || n < base {
			base = n
		}
		got[n] = true
	}
	if base < 0 {
		base = 0
	}
	ok := 0
	for i := 0; i < p.Repeat; i++ {
		if got[base+i] {
			sb.WriteByte('!')
			ok++
		} else {
			sb.WriteByte('.')
		}
	}
	sb.WriteByte('\n')
	if m := pingSentRE.FindStringSubmatch(output); m != nil {
		if r, err := strconv.Atoi(m[2]); err == nil {
			ok = r
		}
	}
	fmt.Fprintf(&sb, "Success rate is %d percent (%d/%d)", ok*100/max(p.Repeat, 1), ok, p.Repeat)
	if m := pingRTTRE.FindStringSubmatch(output); m != nil && ok > 0 {
		ms := func(s string) int { f, _ := strconv.ParseFloat(s, 64); return int(f + 0.5) }
		fmt.Fprintf(&sb, ", round-trip min/avg/max = %d/%d/%d ms", ms(m[1]), ms(m[2]), ms(m[3]))
	}
	sb.WriteByte('\n')
	return sb.String()
}

func (c *cliCtx) runPing(vrf, line string) error {
	p, err := parsePing(line)
	if err != nil {
		return err
	}
	p.VRF = vrf
	args := p.args()
	var out []byte
	if c.capture != nil {
		out, err = c.capture(args[0], args[1:]...)
	} else {
		out, err = exec.Command(args[0], args[1:]...).CombinedOutput()
	}
	text := string(out)
	if err != nil && len(out) == 0 {
		return fmt.Errorf("%v: %w", pingUnparse, err)
	}
	if pingBadRE.MatchString(text) && !pingSeqRE.MatchString(text) && !pingSentRE.MatchString(text) {
		return fmt.Errorf("%% Unrecognized host or address, or protocol not running.")
	}
	fmt.Fprint(c.out, formatPing(p, text))
	return nil
}

// ---------------------------------------------------------------- tech-support

var techSupport = []string{"show version", "show clock", "show running-config", "show ip interface brief", "show ip route",
	"show ip protocols", "show bgp summary", "show ip ospf neighbor", "show isis neighbor", "show ipv6 route", "show logging"}

func (c *cliCtx) showTechSupport() error {
	root := cliTree()
	for _, cmd := range techSupport {
		fmt.Fprintf(c.out, "\n------------------ %s ------------------\n\n", cmd)
		_ = c.exec(root, cmd)
	}
	return nil
}

// ---------------------------------------------------------------- nodes

func ciscoPing() *cliNode {
	vrf := kw("vrf", "VRF ping", param("WORD", "VRF name",
		param("LINE", "Ping destination [repeat N] [size N] [timeout N] [source ADDR] [df-bit]").do(func(c *cliCtx, a []string) error {
			return c.runPing(a[0], a[1])
		})))
	return kw("ping", "Send echo messages", vrf,
		param("LINE", "Ping destination [repeat N] [size N] [timeout N] [source ADDR] [df-bit]").do(func(c *cliCtx, a []string) error {
			return c.runPing("", a[0])
		}))
}

func ciscoTop() []*cliNode {
	nop := func(*cliCtx, []string) error { return nil }
	return []*cliNode{
		kw("enable", "Turn on privileged commands").do(nop),
		kw("disable", "Turn off privileged commands").do(nop),
	}
}

var _ = time.Second

func (c *cliCtx) showIPSSH() error {
	var st SSHStatus
	if err := c.get("/api/ssh", &st); err != nil {
		return err
	}
	writeSSHStatus(c, st)
	return nil
}

func writeSSHStatus(c *cliCtx, st SSHStatus) {
	if !st.Enabled {
		fmt.Fprintln(c.out, "SSH Disabled")
		return
	}
	state := "Enabled"
	if !st.Running {
		state = "Enabled (not running)"
	}
	fmt.Fprintf(c.out, "SSH %s - version 2.0\n", state)
	fmt.Fprintf(c.out, "Port: %d\n", st.Port)
	if len(st.Listen) > 0 {
		fmt.Fprintf(c.out, "Listening on: %s\n", strings.Join(st.Listen, ", "))
	}
	auth := "password, public-key"
	if st.NoPassword {
		auth = "public-key"
	}
	fmt.Fprintf(c.out, "Authentication methods: %s\n", auth)
	fmt.Fprintf(c.out, "Authentication timeout: %d secs; Authentication retries: %d\n", st.Timeout, st.Retries)
	fmt.Fprintf(c.out, "Users: %s\n", strings.Join(st.Users, ", "))
}
