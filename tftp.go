package main

// ============================================================================
// TFTP server, read-only, as on IOS:
//
//	tftp-server PATH [alias NAME] [ACCESS-LIST]
//
// Each line publishes one file (IOS publishes "flash:FILE"; here PATH is an
// absolute file path). Clients ask for the alias, or without one for the path
// or its base name. ACCESS-LIST, a standard (or extended) IPv4 or IPv6 access
// list, limits the clients: denied ones get "access violation". The server
// listens on UDP port 69 of every address (IPv4 and IPv6), only in the VRFs that
// "tftp-server vrf NAME" lines name when there are any (svc_vrf.go), answers read
// requests in octet and netascii mode, with the blksize (RFC 2348),
// tsize and timeout (RFC 2349) options and block number roll-over for files
// larger than 32 MiB at 512-byte blocks. Write requests are refused. VyOS:
// "service tftp-server". Nothing listens until a file is configured.
// ============================================================================

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TFTPServerConfig is the published files.
type TFTPServerConfig struct {
	Files []TFTPFile `json:"files"`
	VRF   string     `json:"vrf,omitempty"`  // tftp-server vrf NAME: answer only in this VRF
	VRFs  []string   `json:"vrfs,omitempty"` // several VRFs, or "default" (svc_vrf.go)
}

// TFTPFile is one "tftp-server PATH [alias NAME] [ACL]".
type TFTPFile struct {
	Path  string `json:"path"`
	Alias string `json:"alias,omitempty"`
	ACL   string `json:"access_list,omitempty"`
}

const (
	tftpPort        = 69
	tftpMaxSessions = 64
	tftpRetries     = 5
)

var (
	tftpTimeout = 2 * time.Second // tests shorten it
	tftpListen  = ":69"           // tests listen on 127.0.0.1:0
)

func (t *TFTPServerConfig) validate(c *Config) error {
	if t == nil {
		return nil
	}
	if err := settleSvcVRFs("tftp-server", &t.VRF, &t.VRFs); err != nil {
		return err
	}
	names := map[string]bool{}
	for _, f := range t.Files {
		if !path.IsAbs(f.Path) || strings.ContainsAny(f.Path, " \t\n") || path.Clean(f.Path) != f.Path {
			return fmt.Errorf("tftp-server %s: give an absolute, clean file path", f.Path)
		}
		if f.Alias != "" && (strings.ContainsAny(f.Alias, " \t\n") || len(f.Alias) > 255) {
			return fmt.Errorf("tftp-server %s: bad alias %q", f.Path, f.Alias)
		}
		for _, n := range f.names() {
			if names[n] {
				return fmt.Errorf("tftp-server %s: the name %s is published twice", f.Path, n)
			}
			names[n] = true
		}
		if f.ACL != "" {
			if c.Firewall == nil {
				return fmt.Errorf("tftp-server %s: access list %s is not configured", f.Path, f.ACL)
			}
			p4, err4 := lookupACL(c.Firewall, f.ACL, false)
			p6, err6 := lookupACL(c.Firewall, f.ACL, true)
			if err := errors.Join(err4, err6); err != nil {
				return err
			}
			if p4 == nil && p6 == nil {
				return fmt.Errorf("tftp-server %s: access list %s is not configured or has no entries", f.Path, f.ACL)
			}
		}
	}
	return nil
}

// names are what a client may ask for.
func (f TFTPFile) names() []string {
	if f.Alias != "" {
		return []string{f.Alias}
	}
	if b := path.Base(f.Path); b != f.Path[1:] {
		return []string{f.Path, f.Path[1:], b}
	}
	return []string{f.Path, f.Path[1:]}
}

// tftpACLs is the compiled access lists the files name, so that the unit
// restarts with the new lists when one changes.
func tftpACLs(c *Config) string {
	var b strings.Builder
	for _, f := range c.TFTPServer.Files {
		if f.ACL == "" || c.Firewall == nil {
			continue
		}
		p4, _ := lookupACL(c.Firewall, f.ACL, false)
		p6, _ := lookupACL(c.Firewall, f.ACL, true)
		fmt.Fprintf(&b, "%s %+v %+v\n", f.ACL, p4, p6)
	}
	return b.String()
}

// tftpGrammar is the global "tftp-server" command.
func tftpGrammar() *cliNode {
	set := func(b *iosB, t []string) error {
		f := TFTPFile{Path: t[1]}
		for i := 2; i < len(t); i++ {
			if t[i] == "alias" {
				f.Alias = t[i+1]
				i++
			} else {
				f.ACL = t[i]
			}
		}
		if b.c.TFTPServer == nil {
			b.c.TFTPServer = &TFTPServerConfig{}
		}
		b.c.TFTPServer.Files = append(slices.DeleteFunc(b.c.TFTPServer.Files, func(x TFTPFile) bool { return x.Path == f.Path }), f)
		return nil
	}
	acl := func() *cliNode { return param("WORD", "Access list of the clients allowed").set(set).key(2) }
	return kw("tftp-server", "Publish a file with the TFTP server",
		svcVRFNode("Answer only in this VRF (repeat for more)", func(b *iosB, v string) {
			if b.c.TFTPServer == nil {
				b.c.TFTPServer = &TFTPServerConfig{}
			}
			b.c.TFTPServer.VRFs = appendUnique(b.c.TFTPServer.VRFs, v)
		}),
		param("PATH", "Absolute path of the file",
			kw("alias", "Name clients ask for",
				param("WORD", "File alias", acl()).set(set).key(2)),
			acl()).set(set).key(2))
}

func renderTFTP(c *Config, w func(int, string, ...any), sep func()) {
	if c.TFTPServer == nil {
		return
	}
	for _, v := range c.TFTPServer.bind() {
		w(0, "tftp-server vrf %s", v)
	}
	for _, f := range c.TFTPServer.Files {
		s := "tftp-server " + f.Path
		if f.Alias != "" {
			s += " alias " + f.Alias
		}
		if f.ACL != "" {
			s += " " + f.ACL
		}
		w(0, "%s", s)
	}
	if len(c.TFTPServer.Files)+len(c.TFTPServer.bind()) > 0 {
		sep()
	}
}

// ---------------------------------------------------------------- the server

// TFTPStats is "show tftp-server".
type TFTPStats struct {
	Files     []TFTPFile    `json:"files"`
	Listen    string        `json:"listen,omitempty"`
	Error     string        `json:"error,omitempty"`
	Listeners []SvcListener `json:"listeners,omitempty"`
	Requests  uint64        `json:"requests"`
	Served    uint64        `json:"served"`
	Denied    uint64        `json:"denied"`
	NotFound  uint64        `json:"not_found"`
	Failed    uint64        `json:"failed"`
	Bytes     uint64        `json:"bytes"`
	Active    int64         `json:"active"`
}

type tftpServer struct {
	conf atomic.Pointer[Config]
	bind *vrfBinder
	conn net.PacketConn // the socket opened last
	addr string         // listen address; tests use 127.0.0.1:0
	mu   sync.Mutex
	ctx  context.Context // of Run: transfers end with it
	st   struct{ requests, served, denied, notFound, failed, bytes atomic.Uint64 }
	act  atomic.Int64
}

func newTFTPServer(c *Config, addr string) *tftpServer {
	s := &tftpServer{addr: addr, ctx: context.Background()}
	s.conf.Store(c)
	s.bind = newVRFBinder("tftp", c.TFTPServer.bind(), udpOpener(func(dev string) ([]net.PacketConn, error) {
		conns, err := listenSvc(dev, addr)
		if err != nil {
			return nil, err
		}
		s.mu.Lock()
		s.conn = conns[0]
		s.mu.Unlock()
		slog.Info("tftp server listening", "address", conns[0].LocalAddr(), "vrf", dev, "files", len(s.conf.Load().TFTPServer.Files))
		return conns, nil
	}, s.receive))
	return s
}

// reconfigure takes new files, access lists and VRFs; transfers go on.
func (s *tftpServer) reconfigure(c *Config) {
	s.conf.Store(c)
	s.bind.set(c.TFTPServer.bind())
}

func (s *tftpServer) stats() TFTPStats {
	t := s.conf.Load().TFTPServer
	out := TFTPStats{Files: t.Files, Listeners: s.bind.listeners(t.bind()), Requests: s.st.requests.Load(), Served: s.st.served.Load(),
		Denied: s.st.denied.Load(), NotFound: s.st.notFound.Load(), Failed: s.st.failed.Load(), Bytes: s.st.bytes.Load(), Active: s.act.Load()}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		out.Listen = s.conn.LocalAddr().String()
		if strings.HasPrefix(s.addr, ":") {
			out.Listen = "UDP port " + s.addr[1:]
		}
	}
	return out
}

// Run serves until ctx ends.
func (s *tftpServer) Run(ctx context.Context) error {
	s.mu.Lock()
	s.ctx = ctx
	s.mu.Unlock()
	defer s.bind.closeAll()
	s.bind.set(s.conf.Load().TFTPServer.bind())
	if err := s.bind.sync(); err != nil {
		return fmt.Errorf("tftp server: %w", err)
	}
	return s.bind.run(ctx)
}

// receive starts a transfer for each request on a socket until it is closed.
func (s *tftpServer) receive(conn net.PacketConn) error {
	s.mu.Lock()
	ctx := s.ctx
	s.mu.Unlock()
	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		req := slices.Clone(buf[:n])
		s.st.requests.Add(1)
		if s.act.Load() >= tftpMaxSessions {
			s.st.failed.Add(1)
			tftpSendError(conn, from, 0, "too many transfers")
			continue
		}
		s.act.Add(1)
		go func() {
			defer s.act.Add(-1)
			s.serve(ctx, conn, from, req)
		}()
	}
}

const (
	tftpRRQ   = 1
	tftpWRQ   = 2
	tftpDATA  = 3
	tftpACK   = 4
	tftpERROR = 5
	tftpOACK  = 6
)

func tftpSendError(c net.PacketConn, to net.Addr, code uint16, msg string) {
	b := binary.BigEndian.AppendUint16(nil, tftpERROR)
	b = binary.BigEndian.AppendUint16(b, code)
	b = append(append(b, msg...), 0)
	c.WriteTo(b, to)
}

// tftpRequest is a parsed RRQ or WRQ.
type tftpRequest struct {
	op         uint16
	file, mode string
	opts       map[string]string
}

func parseTFTPRequest(b []byte) (r tftpRequest, err error) {
	defer recoverInput("tftp request", &err)
	if len(b) < 4 {
		return r, errors.New("short request")
	}
	r.op = binary.BigEndian.Uint16(b)
	parts := bytes.Split(b[2:], []byte{0})
	if len(parts) < 3 || len(parts[len(parts)-1]) != 0 {
		return r, errors.New("malformed request")
	}
	parts = parts[:len(parts)-1]
	r.file, r.mode = string(parts[0]), strings.ToLower(string(parts[1]))
	if r.file == "" {
		return r, errors.New("no file name")
	}
	r.opts = map[string]string{}
	for i := 2; i+1 < len(parts); i += 2 {
		r.opts[strings.ToLower(string(parts[i]))] = string(parts[i+1])
	}
	return r, nil
}

// lookup finds the file a client asks for; denied is set when the access list refuses it.
func (s *tftpServer) lookup(name string, client netip.Addr) (f TFTPFile, found, denied bool) {
	c := s.conf.Load()
	for _, x := range c.TFTPServer.Files {
		if !slices.Contains(x.names(), name) {
			continue
		}
		if x.ACL != "" {
			prog, _ := lookupACL(c.Firewall, x.ACL, client.Is6())
			if prog == nil {
				return x, true, true
			}
			dst := netip.IPv4Unspecified()
			if client.Is6() {
				dst = netip.IPv6Unspecified()
			}
			if _, ok := prog.eval(aclPkt{V6: client.Is6(), Src: client, Dst: dst, Proto: 17, SPort: -1, DPort: tftpPort, ICMPType: -1, ICMPCode: -1}); !ok {
				return x, true, true
			}
		}
		return x, true, false
	}
	return f, false, false
}

func netascii(b []byte) []byte {
	var out bytes.Buffer
	for _, c := range b {
		switch c {
		case '\n':
			out.WriteString("\r\n")
		case '\r':
			out.WriteString("\r\x00")
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

func (s *tftpServer) serve(ctx context.Context, main net.PacketConn, from net.Addr, b []byte) {
	client, ok := udpSource(from)
	if !ok {
		return
	}
	req, err := parseTFTPRequest(b)
	if err != nil {
		s.st.failed.Add(1)
		tftpSendError(main, from, 4, err.Error())
		return
	}
	if req.op == tftpWRQ {
		s.st.denied.Add(1)
		tftpSendError(main, from, 2, "this server is read-only")
		return
	}
	if req.op != tftpRRQ || (req.mode != "octet" && req.mode != "netascii") {
		s.st.failed.Add(1)
		tftpSendError(main, from, 4, "only read requests in octet or netascii mode")
		return
	}
	ca, _ := netip.AddrFromSlice(client.IP)
	f, found, denied := s.lookup(req.file, ca.Unmap())
	switch {
	case !found:
		s.st.notFound.Add(1)
		tftpSendError(main, from, 1, "file not found")
		return
	case denied:
		s.st.denied.Add(1)
		slog.Debug("tftp: client denied by the access list", "client", client, "file", req.file)
		tftpSendError(main, from, 2, "access violation")
		return
	}
	data, err := os.ReadFile(f.Path)
	if err != nil {
		s.st.notFound.Add(1)
		slog.Warn("tftp: cannot read a published file", "path", f.Path, "err", err)
		tftpSendError(main, from, 1, "file not found")
		return
	}
	if req.mode == "netascii" {
		data = netascii(data)
	}
	conn, err := svcReplyDialer(from).Dial("udp", client.String()) // a new port for the transfer (TID)
	if err != nil {
		s.st.failed.Add(1)
		return
	}
	defer conn.Close()
	blk, timeout := 512, tftpTimeout
	var oack []byte
	if v, ok := req.opts["blksize"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 8 {
			blk = min(n, 65464, 1428) // keep blocks within an Ethernet frame
			oack = append(append(append(oack, "blksize\x00"...), strconv.Itoa(blk)...), 0)
		}
	}
	if v, ok := req.opts["timeout"]; ok {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 255 {
			timeout = time.Duration(n) * time.Second
			oack = append(append(append(oack, "timeout\x00"...), v...), 0)
		}
	}
	if _, ok := req.opts["tsize"]; ok {
		oack = append(append(append(oack, "tsize\x00"...), strconv.Itoa(len(data))...), 0)
	}
	// send transmits a packet until the ACK of block n arrives
	ack := make([]byte, 516)
	send := func(pkt []byte, n uint16) bool {
		for range tftpRetries {
			if ctx.Err() != nil {
				return false
			}
			if _, err := conn.Write(pkt); err != nil {
				return false
			}
			deadline := time.Now().Add(timeout)
			for {
				conn.SetReadDeadline(deadline)
				k, err := conn.Read(ack)
				if err != nil {
					break // timeout: send again
				}
				if k >= 4 && binary.BigEndian.Uint16(ack) == tftpERROR {
					return false
				}
				if k >= 4 && binary.BigEndian.Uint16(ack) == tftpACK && binary.BigEndian.Uint16(ack[2:]) == n {
					return true
				}
			}
		}
		return false
	}
	if oack != nil {
		if !send(append(binary.BigEndian.AppendUint16(nil, tftpOACK), oack...), 0) {
			s.st.failed.Add(1)
			return
		}
	}
	for i := 0; ; i++ {
		lo := min(i*blk, len(data))
		hi := min(lo+blk, len(data))
		n := uint16(i + 1) // rolls over to 0 after 65535
		pkt := binary.BigEndian.AppendUint16(nil, tftpDATA)
		pkt = binary.BigEndian.AppendUint16(pkt, n)
		pkt = append(pkt, data[lo:hi]...)
		if !send(pkt, n) {
			s.st.failed.Add(1)
			slog.Debug("tftp: transfer failed", "client", client, "file", req.file, "block", i+1)
			return
		}
		s.st.bytes.Add(uint64(hi - lo))
		if hi-lo < blk {
			break
		}
	}
	s.st.served.Add(1)
	slog.Info("tftp: file sent", "client", client.IP.String(), "file", req.file, "bytes", len(data))
}

// ---------------------------------------------------------------- API and CLI

func (r *Router) tftpAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/tftp-server", func(w http.ResponseWriter, _ *http.Request) {
		s := r.tftp.Load()
		if s == nil {
			js(w, TFTPStats{Files: []TFTPFile{}})
			return
		}
		js(w, s.stats())
	})
}

func (c *cliCtx) showTFTP() error {
	var st TFTPStats
	if err := c.get("/api/tftp-server", &st); err != nil {
		return err
	}
	c.printTFTP(st)
	return nil
}

func (c *cliCtx) printTFTP(st TFTPStats) {
	if len(st.Files) == 0 {
		fmt.Fprintln(c.out, "TFTP server not configured (tftp-server PATH)")
		return
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "TFTP server not running: %s\n", st.Error)
	} else {
		fmt.Fprintf(c.out, "TFTP server listening on %s, %d transfers active\n", orStr(st.Listen, "no socket"), st.Active)
	}
	if len(st.Listeners) > 0 {
		fmt.Fprintf(c.out, "Answering in: %s\n", svcListenText(st.Listeners))
	}
	t := c.tab()
	fmt.Fprintln(t, "File\tAlias\tAccess list")
	for _, f := range st.Files {
		fmt.Fprintf(t, "%s\t%s\t%s\n", f.Path, dashIfEmpty(f.Alias), dashIfEmpty(f.ACL))
	}
	t.Flush()
	fmt.Fprintf(c.out, "Requests %d, served %d, denied %d, not found %d, failed %d, bytes sent %d\n",
		st.Requests, st.Served, st.Denied, st.NotFound, st.Failed, st.Bytes)
}
