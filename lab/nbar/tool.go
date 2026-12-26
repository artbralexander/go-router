//go:build ignore

// The servers and the special clients of the application recognition lab (lab/nbar).
//
//	tool serve                     HTTP on 80, HTTPS on 443 and 8443, an SSH banner on 2022,
//	                               a mute server on 4000 and UDP echo on 443, 4000 and 9102;
//	                               GET /N answers N bytes
//	tool split SRC DST NAME N      HTTPS GET /N whose ClientHello is sent in three segments
//	tool ech SRC DST OUTER INNER   a ClientHello with the inner name encrypted
//	tool say SRC DST               16 short lines of nothing known, over TCP
//	tool flood SRC[,SRC...] DST SECONDS
//	                               UDP datagrams from ever new ports, as fast as it goes
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func serve() {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.Trim(r.URL.Path, "/"))
		w.Header().Set("Content-Length", strconv.Itoa(n))
		b := bytes.Repeat([]byte("x"), 4096)
		for n > 0 {
			k, err := w.Write(b[:min(n, len(b))])
			if err != nil {
				return
			}
			n -= k
		}
	})
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour), DNSNames: []string{"lab.example"}}
	cert := tls.Certificate{Certificate: [][]byte{must(x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key))}, PrivateKey: key}
	for _, p := range []string{":443", ":8443"} {
		go func() {
			s := &http.Server{Addr: p, Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, ErrorLog: log.New(io.Discard, "", 0)}
			log.Fatal(s.ListenAndServeTLS("", ""))
		}()
	}
	go func() { log.Fatal(http.ListenAndServe(":80", h)) }()
	for p, banner := range map[string]string{":2022": "SSH-2.0-lab\r\n", ":4000": ""} {
		l := must(net.Listen("tcp", p))
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					_, _ = io.WriteString(c, banner)
					_, _ = io.Copy(io.Discard, c)
				}()
			}
		}()
	}
	// not the wildcard address: the answers must come from the address that was asked
	for _, p := range []string{"203.0.113.80:443", "203.0.113.80:4000", "203.0.113.80:9102"} {
		c := must(net.ListenPacket("udp", p))
		go func() {
			b := make([]byte, 2048)
			for {
				if n, a, err := c.ReadFrom(b); err == nil {
					_, _ = c.WriteTo(b[:n], a)
				}
			}
		}()
	}
	select {}
}

func dial(src, dst string) net.Conn {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}, Timeout: 5 * time.Second}
	return must(d.Dial("tcp", dst))
}

// cut sends what is written first in three pieces.
type cut struct {
	net.Conn
	done bool
}

func (c *cut) Write(b []byte) (int, error) {
	if c.done {
		return c.Conn.Write(b)
	}
	c.done = true
	k := len(b) / 3
	for _, p := range [][]byte{b[:k], b[k : 2*k], b[2*k:]} {
		if _, err := c.Conn.Write(p); err != nil {
			return 0, err
		}
		time.Sleep(50 * time.Millisecond)
	}
	return len(b), nil
}

func echConfigs(name string) []byte {
	pub := must(ecdh.X25519().GenerateKey(rand.Reader)).PublicKey().Bytes()
	c := []byte{7, 0, 0x20, 0, byte(len(pub))}
	c = append(append(c, pub...), 0, 4, 0, 1, 0, 1, 32, byte(len(name)))
	c = append(append(c, name...), 0, 0)
	l := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(c)))
	l = append(l, c...)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(l))), l...)
}

func main() {
	a := append(os.Args[1:], "", "", "", "", "")
	switch a[0] {
	case "serve":
		serve()
	case "split":
		t := tls.Client(&cut{Conn: dial(a[1], a[2])}, &tls.Config{ServerName: a[3], InsecureSkipVerify: true})
		must(fmt.Fprintf(t, "GET /%s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", a[4]))
		fmt.Println(must(io.Copy(io.Discard, t)))
	case "ech":
		// the lab's server knows no such key and refuses: what counts is what was sent
		err := tls.Client(dial(a[1], a[2]), &tls.Config{ServerName: a[4], MinVersion: tls.VersionTLS13, EncryptedClientHelloConfigList: echConfigs(a[3])}).Handshake()
		fmt.Println(err)
	case "say":
		c := dial(a[1], a[2])
		for range 16 {
			must(io.WriteString(c, "nothing\n"))
			time.Sleep(20 * time.Millisecond)
		}
		c.Close()
	case "flood":
		secs, _ := strconv.Atoi(a[3])
		dst := must(net.ResolveUDPAddr("udp", a[2]))
		n, srcs := 0, strings.Split(a[1], ",")
		for end := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(end); {
			c, err := net.DialUDP("udp", &net.UDPAddr{IP: net.ParseIP(srcs[n%len(srcs)])}, dst)
			if err != nil {
				continue
			}
			_, _ = c.Write([]byte("flood flood flood flood"))
			c.Close()
			n++
		}
		fmt.Println(n)
	default:
		log.Fatal("unknown command")
	}
}
