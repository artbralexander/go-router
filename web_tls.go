package main

import (
	"context"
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
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// HTTPS for the web UI ("ip http secure-server"). The router makes itself a
// certificate on first use and keeps it, so that a browser that accepted it once keeps
// accepting it; the operator can put a certificate from their own CA in its place.
// Without HTTPS, basic authentication sends the password readable by anyone on the path.

// webTLSDir holds web.crt and web.key. Replaced by tests.
var webTLSDir = "/var/lib/bgprouter"

func webTLSFiles() (cert, key string) {
	return filepath.Join(webTLSDir, "web.crt"), filepath.Join(webTLSDir, "web.key")
}

// webCertificate loads the certificate, or creates a self-signed one for the names
// the router is reached by: the listen address (when not a wildcard) and the hostname.
func webCertificate(listen, hostname string) (tls.Certificate, error) {
	certFile, keyFile := webTLSFiles()
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		return c, nil
	} else if _, statErr := os.Stat(certFile); statErr == nil {
		// there is one but it does not load: never overwrite what the operator put there
		return tls.Certificate{}, fmt.Errorf("web certificate %s: %w", certFile, err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	name := orStr(hostname, "bgprouter")
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{name, "localhost"},
	}
	if host, _, err := net.SplitHostPort(listen); err == nil {
		if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
			tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := os.MkdirAll(webTLSDir, 0o755); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	slog.Info("web UI certificate created", "file", certFile)
	return tls.LoadX509KeyPair(certFile, keyFile)
}

func certFingerprint(c tls.Certificate) string {
	if len(c.Certificate) == 0 {
		return ""
	}
	s := sha256.Sum256(c.Certificate[0])
	return hex.EncodeToString(s[:])
}

// webListen opens a web UI listener, HTTPS with secure-server, else plain HTTP. dev is
// the VRF device it is bound to ("ip http vrf NAME", svc_vrf.go), "" for none.
func webListen(c *Config, dev string) (net.Listener, error) {
	var lc net.ListenConfig
	if dev != "" {
		lc.Control = bindToDevice(dev)
	}
	l, err := lc.Listen(context.Background(), "tcp", c.Web.Listen)
	if err != nil || !c.Web.TLS {
		return l, err
	}
	if c.Web.TrustPoint != "" { // PKI: ip http secure-trustpoint (pki.go)
		cfg, err := pkiWebTLS(c.Web.TrustPoint)
		if err != nil {
			l.Close()
			return nil, err
		}
		slog.Info("web UI serves HTTPS", "listen", c.Web.Listen, "trustpoint", c.Web.TrustPoint)
		return tls.NewListener(l, cfg), nil
	}
	cert, err := webCertificate(c.Web.Listen, c.Hostname)
	if err != nil {
		l.Close()
		return nil, err
	}
	slog.Info("web UI serves HTTPS", "listen", c.Web.Listen, "sha256_fingerprint", certFingerprint(cert))
	return tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}), nil
}

func isLoopbackHost(host string) bool {
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
