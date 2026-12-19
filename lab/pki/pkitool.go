//go:build ignore

// pkitool is the outside world of lab/pki.sh: a CA that signs the router's request,
// an HTTPS client that verifies the web UI and prints its certificate's fingerprint,
// and a TLS syslog receiver (RFC 5425) that requires a client certificate from the CA.
//
//	pkitool ca DIR                      DIR/ca.pem, DIR/ca.key
//	pkitool sign DIR CSR OUT            OUT: the signed certificate, then the CA
//	pkitool expired DIR OUT             OUT: a key and an expired certificate for it
//	pkitool get URL CAFILE USER:PASS    GET over verified HTTPS; prints the leaf's SHA-256
//	pkitool syslog DIR ADDR IP OUT      mutual-TLS receiver; OUT gets "CLIENT cn" and messages
//
// Build: docker run --rm -v "$PWD/lab/pki:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o pkitool pkitool.go
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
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

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func loadCA(dir string) (*x509.Certificate, *ecdsa.PrivateKey) {
	b, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	must(err)
	p, _ := pem.Decode(b)
	ca, err := x509.ParseCertificate(p.Bytes)
	must(err)
	b, err = os.ReadFile(filepath.Join(dir, "ca.key"))
	must(err)
	p, _ = pem.Decode(b)
	k, err := x509.ParseECPrivateKey(p.Bytes)
	must(err)
	return ca, k
}

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func serial() *big.Int { return big.NewInt(time.Now().UnixNano()) }

func main() {
	if len(os.Args) < 3 {
		log.Fatal("usage: pkitool ca|sign|expired|get|syslog ...")
	}
	a := os.Args[2:]
	switch os.Args[1] {
	case "ca":
		must(os.MkdirAll(a[0], 0o700))
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "Lab Outside CA"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour), IsCA: true,
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, t, t, k.Public(), k)
		must(err)
		kd, _ := x509.MarshalECPrivateKey(k)
		must(os.WriteFile(filepath.Join(a[0], "ca.pem"), certPEM(der), 0o644))
		must(os.WriteFile(filepath.Join(a[0], "ca.key"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600))
	case "sign":
		ca, k := loadCA(a[0])
		b, err := os.ReadFile(a[1])
		must(err)
		p, _ := pem.Decode(b[strings.Index(string(b), "-----BEGIN"):])
		csr, err := x509.ParseCertificateRequest(p.Bytes)
		must(err)
		must(csr.CheckSignature())
		t := &x509.Certificate{SerialNumber: serial(), Subject: csr.Subject, DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, csr.PublicKey, k)
		must(err)
		must(os.WriteFile(a[2], append(certPEM(der), certPEM(ca.Raw)...), 0o644))
	case "expired":
		ca, k := loadCA(a[0])
		leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "old"},
			NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, leafKey.Public(), k)
		must(err)
		kd, _ := x509.MarshalPKCS8PrivateKey(leafKey)
		must(os.WriteFile(a[1], append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), certPEM(der)...), 0o600))
	case "get":
		b, err := os.ReadFile(a[1])
		must(err)
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(b)
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		req, _ := http.NewRequest("GET", a[0], nil)
		if u, p, ok := strings.Cut(a[2], ":"); ok {
			req.SetBasicAuth(u, p)
		}
		resp, err := cl.Do(req)
		must(err)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			log.Fatalf("status %d", resp.StatusCode)
		}
		fp := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
		fmt.Println(strings.ToUpper(hex.EncodeToString(fp[:])), resp.TLS.PeerCertificates[0].Subject.String())
	case "syslog":
		ca, k := loadCA(a[0])
		ip := net.ParseIP(a[2])
		srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		t := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: a[2]}, IPAddresses: []net.IP{ip},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, t, ca, srvKey.Public(), k)
		must(err)
		pool := x509.NewCertPool()
		pool.AddCert(ca)
		ln, err := tls.Listen("tcp", a[1], &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: srvKey}},
			ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert})
		must(err)
		out, err := os.Create(a[3])
		must(err)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc := c.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					fmt.Fprintf(out, "REJECTED %v\n", err)
					return
				}
				fmt.Fprintf(out, "CLIENT %s\n", tc.ConnectionState().PeerCertificates[0].Subject.CommonName)
				br := bufio.NewReader(tc)
				for {
					n, err := br.ReadString(' ')
					if err != nil {
						return
					}
					size, err := strconv.Atoi(strings.TrimSpace(n))
					if err != nil || size <= 0 || size > 1<<16 {
						fmt.Fprintf(out, "BAD FRAME %q\n", n)
						return
					}
					msg := make([]byte, size)
					if _, err := io.ReadFull(br, msg); err != nil {
						return
					}
					out.Write(append(msg, '\n'))
				}
			}(c)
		}
	default:
		log.Fatal("unknown command")
	}
}
