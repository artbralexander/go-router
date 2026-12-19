package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"
)

// syslogTLSConfig is the client side of RFC 5425: TLS 1.2 or later, the server's
// certificate checked against the system roots or the host's ca-file, for the
// configured host name or address.
func syslogTLSConfig(h SyslogHost) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: h.Host}
	if h.CAFile != "" {
		pem, err := os.ReadFile(h.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificates", h.CAFile)
		}
		cfg.RootCAs = pool
	}
	if h.TrustPoint != "" { // PKI (pki.go): CA certificates, and a client certificate if it has one
		return pkiSyslogTLS(cfg, h.TrustPoint, time.Now())
	}
	return cfg, nil
}
