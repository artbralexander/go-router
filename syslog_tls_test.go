package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testTLSCert is a self-signed certificate for 127.0.0.1, and its PEM.
func testTLSCert(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "syslog"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSyslogTLS(t *testing.T) {
	cert, caPEM := testTLSCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	got := make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					// RFC 5425 framing: MSG-LEN SP SYSLOG-MSG
					n, err := r.ReadString(' ')
					if err != nil {
						return
					}
					l, _ := strconv.Atoi(strings.TrimSpace(n))
					b := make([]byte, l)
					if _, err := r.Read(b); err != nil {
						return
					}
					got <- string(b)
				}
			}()
		}
	}()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(ca, caPEM, 0o644)
	port := ln.Addr().(*net.TCPAddr).Port
	hub := newLogHub(io.Discard, &logRing{max: 10})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hub.configure(&LoggingConfig{Trap: "informational"}, "r1")
	hub.setRemotes(ctx, []SyslogHost{{Host: "127.0.0.1", Transport: "tls", Port: port, CAFile: ca}}, "")
	slog.New(hub.handler(slog.LevelInfo)).Info("over tls")
	select {
	case m := <-got:
		if !strings.Contains(m, " bgprouter ") || !strings.Contains(m, "over tls") {
			t.Fatalf("%q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("nothing received: %+v", hub.status())
	}
	// without the CA the server is not trusted, and nothing is sent
	c, err := syslogDial(ctx, SyslogHost{Host: "127.0.0.1", Transport: "tls", Port: port}, "")
	if err == nil {
		c.Close()
		t.Fatal("untrusted server accepted")
	}
}

func TestSyslogTLSConfig(t *testing.T) {
	c, err := parseIOS("router-id 1.1.1.1\nlogging host 192.0.2.9 transport tls ca-file /etc/ssl/syslog-ca.pem\nlogging host 192.0.2.10 transport tls port 6515\nlogging host 192.0.2.11 transport tls port 6514\n")
	if err != nil {
		t.Fatal(err)
	}
	h := c.System.Logging.Hosts
	if h[0].Transport != "tls" || h[0].CAFile != "/etc/ssl/syslog-ca.pem" || h[1].Port != 6515 || h[2].Port != 0 {
		t.Fatalf("%+v", h)
	}
	out := renderIOS(c)
	for _, l := range []string{"logging host 192.0.2.9 transport tls ca-file /etc/ssl/syslog-ca.pem\n", "logging host 192.0.2.10 transport tls port 6515\n", "logging host 192.0.2.11 transport tls\n"} {
		if !strings.Contains(out, l) {
			t.Fatalf("%q missing:\n%s", l, out)
		}
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip %v", err)
	}
	for _, bad := range []string{"logging host 192.0.2.9 transport tcp ca-file /x\n", "logging host 192.0.2.9 transport tls ca-file rel.pem\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
