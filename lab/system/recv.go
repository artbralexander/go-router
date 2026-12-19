//go:build ignore

// recv is the far end of lab/system.sh: an RFC 5425 syslog-over-TLS receiver with a
// self-signed certificate (written out for the router's ca-file) and an HTTP server
// that stores PUT uploads behind basic authentication. Build it with
//
//	docker run --rm -v "$PWD/lab/system:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o recv recv.go
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	ip := flag.String("ip", "192.0.2.2", "address in the certificate")
	tlsAddr := flag.String("tls", ":6514", "syslog over TLS listen address")
	caOut := flag.String("ca", "/tmp/ca.pem", "where to write the certificate")
	logOut := flag.String("log", "/tmp/tls-syslog.out", "received syslog messages")
	httpAddr := flag.String("http", ":8081", "HTTP PUT listen address")
	dir := flag.String("dir", "/tmp/put", "where uploads go")
	user := flag.String("user", "bk", "basic auth user")
	pass := flag.String("pass", "", "basic auth password")
	flag.Parse()

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: *ip},
		IPAddresses:           []net.IP{net.ParseIP(*ip)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*caOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *tlsAddr, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		log.Fatal(err)
	}
	out, _ := os.Create(*logOut)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go readFrames(c, out)
		}
	}()

	os.MkdirAll(*dir, 0o755)
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if r.Method != http.MethodPut || !ok || u != *user || p != *pass {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		os.WriteFile(filepath.Join(*dir, filepath.Base(r.URL.Path)), b, 0o644)
		w.WriteHeader(http.StatusCreated)
	})
	log.Fatal(http.ListenAndServe(*httpAddr, nil))
}

// readFrames writes each octet-counted (RFC 5425) message on its own line.
func readFrames(c net.Conn, out *os.File) {
	defer c.Close()
	br := bufio.NewReader(c)
	for {
		n, err := br.ReadString(' ')
		if err != nil {
			return
		}
		size, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || size <= 0 || size > 1<<16 {
			out.WriteString("BAD FRAME " + n + "\n")
			return
		}
		msg := make([]byte, size)
		if _, err := io.ReadFull(br, msg); err != nil {
			return
		}
		out.Write(append(msg, '\n'))
	}
}
