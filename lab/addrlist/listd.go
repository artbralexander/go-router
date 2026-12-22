// listd is the lab's list server. It serves the files of a directory over HTTP and HTTPS
// with ETags, and misbehaves when told to: a file NAME.mode next to NAME holds
//
//	500        answer 503 with Retry-After: 1
//	cut        close the connection in the middle of the list
//	page       answer 200 with an HTML error page
//	key VALUE  answer only with the header X-Api-Key: VALUE, otherwise 403
//
// Each request is a line in LOG: the client's address, the path, the status.
//
//	listd DIR LOG HTTP-ADDRESS HTTPS-ADDRESS CA-FILE
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

// certificate makes a CA, writes it to file, and returns a server certificate for host.
func certificate(host, file string) tls.Certificate {
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Lab list CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	caDER := must(x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey))
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "lists"}, NotBefore: ca.NotBefore, NotAfter: ca.NotAfter,
		IPAddresses: []net.IP{net.ParseIP(host)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	der := must(x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey))
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	dir, addr, tlsAddr := os.Args[1], os.Args[3], os.Args[4]
	out := must(os.OpenFile(os.Args[2], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644))
	var mu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		client, _, _ := net.SplitHostPort(r.RemoteAddr)
		note := func(status string) {
			mu.Lock()
			defer mu.Unlock()
			fmt.Fprintln(out, client, name, status)
		}
		mode, _ := os.ReadFile(filepath.Join(dir, name+".mode"))
		body, err := os.ReadFile(filepath.Join(dir, name))
		f := strings.Fields(string(mode))
		switch {
		case err != nil:
			note("404")
			http.NotFound(w, r)
			return
		case len(f) == 2 && f[0] == "key" && r.Header.Get("X-Api-Key") != f[1]:
			note("403")
			http.Error(w, "no key", 403)
			return
		case len(f) == 1 && f[0] == "500":
			note("503")
			w.Header().Set("Retry-After", "1")
			http.Error(w, "busy", 503)
			return
		case len(f) == 1 && f[0] == "page":
			note("page")
			fmt.Fprint(w, "<html><body>\n<h1>Maintenance</h1>\n<p>Back soon.</p>\n</body></html>\n")
			return
		case len(f) == 1 && f[0] == "cut":
			note("cut")
			w.Header().Set("Content-Length", fmt.Sprint(len(body)))
			_, _ = w.Write(body[:len(body)*2/3])
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
		tag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			note("304")
			w.WriteHeader(304)
			return
		}
		note("200")
		_, _ = w.Write(body)
	})
	host, _, _ := net.SplitHostPort(tlsAddr)
	s := &http.Server{Addr: tlsAddr, Handler: h, TLSConfig: &tls.Config{Certificates: []tls.Certificate{certificate(host, os.Args[5])}}}
	go func() { log.Fatal(s.ListenAndServeTLS("", "")) }()
	log.Fatal(http.ListenAndServe(addr, h))
}
