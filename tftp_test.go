package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func init() {
	tftpTimeout = 300 * time.Millisecond
	tftpListen = "127.0.0.1:0"
}

func TestTFTPConfig(t *testing.T) {
	cfg := "router-id 192.0.2.1\naccess-list 5 permit 10.0.0.0 0.0.0.255\n" +
		"tftp-server /srv/tftp/boot.img\ntftp-server /srv/tftp/a.cfg alias router.cfg 5\ntftp-server /srv/x 5\n"
	c, err := parseIOS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := []TFTPFile{{Path: "/srv/tftp/boot.img"}, {Path: "/srv/tftp/a.cfg", Alias: "router.cfg", ACL: "5"}, {Path: "/srv/x", ACL: "5"}}
	if !reflect.DeepEqual(c.TFTPServer.Files, want) {
		t.Fatalf("got %+v", c.TFTPServer.Files)
	}
	text := renderIOS(c)
	wantLines(t, text, "tftp-server /srv/tftp/boot.img", "tftp-server /srv/tftp/a.cfg alias router.cfg 5", "tftp-server /srv/x 5")
	d, err := parseIOS(text)
	if err != nil || !reflect.DeepEqual(c.TFTPServer, d.TFTPServer) {
		t.Fatalf("round trip: %v\n%s", err, text)
	}
	// the same path again replaces the line
	c, _ = parseIOS("router-id 192.0.2.1\ntftp-server /a/b\ntftp-server /a/b alias b2\n")
	if len(c.TFTPServer.Files) != 1 || c.TFTPServer.Files[0].Alias != "b2" {
		t.Errorf("replace: %+v", c.TFTPServer.Files)
	}
	if !strings.Contains(strings.Join(controlPlaneRules(c), "\n"), "udp dport 69") {
		t.Errorf("no input accept for TFTP")
	}
	for _, bad := range []string{
		"tftp-server boot.img",
		"tftp-server /a/../b",
		"tftp-server /a/b 7",
		"tftp-server /a/b\ntftp-server /c/b",
		"tftp-server /a/b alias x\ntftp-server /c/d alias x",
	} {
		if _, err := parseIOS("router-id 192.0.2.1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// tftpGet reads a file the way a client does, ACKing every block.
func tftpGet(t *testing.T, srv net.Addr, file, mode string, opts ...string) ([]byte, map[string]string, error) {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	req := binary.BigEndian.AppendUint16(nil, tftpRRQ)
	req = append(append(append(append(req, file...), 0), mode...), 0)
	for _, o := range opts {
		req = append(append(req, o...), 0)
	}
	c.WriteTo(req, srv)
	var data []byte
	oack := map[string]string{}
	buf := make([]byte, 70000)
	blk, next := 512, uint16(1)
	for {
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return nil, nil, err
		}
		ack := func(b uint16) {
			c.WriteTo(binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, tftpACK), b), from)
		}
		switch binary.BigEndian.Uint16(buf) {
		case tftpERROR:
			return nil, nil, &net.AddrError{Err: string(bytes.TrimRight(buf[4:n], "\x00")), Addr: strconv.Itoa(int(binary.BigEndian.Uint16(buf[2:])))}
		case tftpOACK:
			f := strings.Split(strings.TrimRight(string(buf[2:n]), "\x00"), "\x00")
			for i := 0; i+1 < len(f); i += 2 {
				oack[f[i]] = f[i+1]
			}
			if v, ok := oack["blksize"]; ok {
				blk, _ = strconv.Atoi(v)
			}
			ack(0)
		case tftpDATA:
			b := binary.BigEndian.Uint16(buf[2:])
			if b == next {
				data = append(data, buf[4:n]...)
				next++
			}
			ack(b)
			if b == next-1 && n-4 < blk {
				return data, oack, nil
			}
		}
	}
}

func TestTFTPTransfer(t *testing.T) {
	dir := t.TempDir()
	big := bytes.Repeat([]byte("0123456789abcdef"), 4000) // 64000 bytes: many blocks, last one short
	os.WriteFile(filepath.Join(dir, "big.bin"), big, 0o644)
	os.WriteFile(filepath.Join(dir, "exact"), make([]byte, 1024), 0o644) // a multiple of 512: ends with an empty block
	os.WriteFile(filepath.Join(dir, "text"), []byte("a\nb\rc"), 0o644)
	os.WriteFile(filepath.Join(dir, "secret"), []byte("x"), 0o644)
	c, err := parseIOS("router-id 192.0.2.1\naccess-list 5 permit 10.0.0.0 0.0.0.255\n")
	if err != nil {
		t.Fatal(err)
	}
	c.TFTPServer = &TFTPServerConfig{Files: []TFTPFile{
		{Path: filepath.ToSlash(filepath.Join(dir, "big.bin"))},
		{Path: filepath.ToSlash(filepath.Join(dir, "exact")), Alias: "exact.bin"},
		{Path: filepath.ToSlash(filepath.Join(dir, "text"))},
		{Path: filepath.ToSlash(filepath.Join(dir, "secret")), ACL: "5"},
		{Path: filepath.ToSlash(filepath.Join(dir, "missing")), Alias: "gone"},
	}}
	s := newTFTPServer(c, "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	var addr net.Addr
	for range 100 {
		if st := s.stats(); st.Listen != "" {
			addr, _ = net.ResolveUDPAddr("udp", st.Listen)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == nil {
		t.Fatal("server did not start")
	}
	got, _, err := tftpGet(t, addr, "big.bin", "octet")
	if err != nil || !bytes.Equal(got, big) {
		t.Fatalf("octet by base name: %v, %d bytes", err, len(got))
	}
	got, oack, err := tftpGet(t, addr, "big.bin", "octet", "blksize", "1400", "tsize", "0", "timeout", "3")
	if err != nil || !bytes.Equal(got, big) || oack["blksize"] != "1400" || oack["tsize"] != "64000" || oack["timeout"] != "3" {
		t.Fatalf("with options: %v, %d bytes, %v", err, len(got), oack)
	}
	got, oack, _ = tftpGet(t, addr, "big.bin", "octet", "blksize", "9000")
	if !bytes.Equal(got, big) || oack["blksize"] != "1428" {
		t.Errorf("blksize is capped to a frame: %v", oack)
	}
	if got, _, err = tftpGet(t, addr, "exact.bin", "octet"); err != nil || len(got) != 1024 {
		t.Errorf("alias, block multiple: %v, %d", err, len(got))
	}
	if _, _, err = tftpGet(t, addr, "exact", "octet"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("a file with an alias answers to it only: %v", err)
	}
	if got, _, _ = tftpGet(t, addr, "text", "netascii"); string(got) != "a\r\nb\r\x00c" {
		t.Errorf("netascii: %q", got)
	}
	if _, _, err = tftpGet(t, addr, "secret", "octet"); err == nil || !strings.Contains(err.Error(), "access violation") {
		t.Errorf("access list: %v", err)
	}
	if _, found, denied := s.lookup("secret", netip.MustParseAddr("10.0.0.7")); !found || denied {
		t.Errorf("a client the access list permits is denied")
	}
	if _, _, err = tftpGet(t, addr, "gone", "octet"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("unreadable file: %v", err)
	}
	if _, _, err = tftpGet(t, addr, "../etc/passwd", "octet"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("unpublished: %v", err)
	}
	// write requests are refused
	wc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer wc.Close()
	wc.WriteTo(append(binary.BigEndian.AppendUint16(nil, tftpWRQ), "big.bin\x00octet\x00"...), addr)
	buf := make([]byte, 100)
	wc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, _, err := wc.ReadFrom(buf); err != nil || binary.BigEndian.Uint16(buf) != tftpERROR || !strings.Contains(string(buf[:n]), "read-only") {
		t.Errorf("WRQ: %v %q", err, buf)
	}
	// a client that stops ACKing: the transfer is given up
	lc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	lc.WriteTo(append(binary.BigEndian.AppendUint16(nil, tftpRRQ), "big.bin\x00octet\x00"...), addr)
	lc.Close()
	deadline := time.Now().Add(5 * time.Second)
	for s.stats().Failed == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	st := s.stats()
	if st.Served != 5 || st.Denied != 2 || st.NotFound != 3 || st.Failed != 1 || st.Active != 0 {
		t.Errorf("stats: %+v", st)
	}
	// the CLI
	var out bytes.Buffer
	(&cliCtx{out: &out}).printTFTP(st)
	wantLines(t, out.String(), "TFTP server listening on "+st.Listen+", 0 transfers active")
	if !strings.Contains(out.String(), "Requests 11, served 5, denied 2, not found 3, failed 1") {
		t.Errorf("show:\n%s", out.String())
	}
}

func TestTFTPRequestParse(t *testing.T) {
	r, err := parseTFTPRequest([]byte("\x00\x01f\x00OCTET\x00BLKSIZE\x001024\x00"))
	if err != nil || r.file != "f" || r.mode != "octet" || r.opts["blksize"] != "1024" {
		t.Errorf("%+v %v", r, err)
	}
	for _, bad := range []string{"", "\x00\x01", "\x00\x01f", "\x00\x01f\x00octet", "\x00\x01\x00octet\x00"} {
		if _, err := parseTFTPRequest([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
