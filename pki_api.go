package main

// The PKI unit, API and enrollment (pki.go). Generating keys, enrolling and
// importing are for the router itself (the local socket): they write the key store
// and change the running configuration, which "write memory" then saves.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"
)

var pkiWatch struct {
	mu   sync.Mutex
	stop func()
}

// startPKI publishes the trustpoints to their users and checks expiry now and daily.
func (r *Router) startPKI(c *Config) error {
	r.startACME(c) // before the state below, which holds its certificates
	setPKIState(c, keyStoreFor(r.cfgPath))
	pkiExpiryCheck(c, time.Now())
	pkiWatch.mu.Lock()
	defer pkiWatch.mu.Unlock()
	if pkiWatch.stop == nil {
		pkiWatch.stop = r.super.start(r.ctx, "pki-expiry", func(ctx context.Context) error {
			t := time.NewTicker(24 * time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					pkiExpiryCheck(r.config(), time.Now())
				}
			}
		})
		r.onStop("pki", func() {
			pkiWatch.mu.Lock()
			defer pkiWatch.mu.Unlock()
			if pkiWatch.stop != nil {
				pkiWatch.stop()
				pkiWatch.stop = nil
			}
			r.stopACME()
			setPKIState(nil, keyStoreFor(r.cfgPath))
		})
	}
	return nil
}

// pkiEnsureKey returns the trustpoint's key pair, generating it as configured.
func pkiEnsureKey(keys *keyStore, tp TrustPoint) (crypto.Signer, bool, error) {
	if k, err := keys.pkiSigner(tp.keyLabel()); err == nil {
		return k, false, nil
	}
	if kind, _, err := keys.read(tp.keyLabel()); err == nil {
		return nil, false, fmt.Errorf("key %s is a %s key, not an rsa or ec key", tp.keyLabel(), kind)
	}
	if _, err := keys.generatePKIKey(tp.keyLabel(), tp.keyKind(), tp.keyBits()); err != nil {
		return nil, false, err
	}
	k, err := keys.pkiSigner(tp.keyLabel())
	return k, true, err
}

// PKIEnrollResult answers "crypto pki enroll".
type PKIEnrollResult struct {
	CSR          string         `json:"csr,omitempty"` // terminal enrollment: the PKCS#10 request
	KeyGenerated bool           `json:"key_generated,omitempty"`
	Certificate  *PKICertStatus `json:"certificate,omitempty"` // the certificate installed
	Kept         bool           `json:"kept,omitempty"`        // on disk already, not in the configuration (ACME)
}

// pkiEdit applies f to a copy of the running configuration's trustpoint and runs the
// result.
func (r *Router) pkiEdit(req *http.Request, name string, f func(cfg *Config, tp *TrustPoint) error) (*Config, error) {
	cfg, err := parseIOS(renderIOS(r.config()))
	if err != nil {
		return nil, err
	}
	tp := cfg.trustPoint(name)
	if tp == nil {
		return nil, fmt.Errorf("no trustpoint %s: configure crypto pki trustpoint %s first", name, name)
	}
	if err := f(cfg, tp); err != nil {
		return nil, err
	}
	text := renderIOS(cfg)
	if cfg, err = parseIOS(text); err != nil {
		return nil, err
	}
	m := changeMeta{Source: "cli", Comment: "crypto pki"}
	m.User, m.Session = requestIdentity(req)
	if _, err := r.changeConfig(cfg, []byte(text), m); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (r *Router) pkiEnroll(req *http.Request, name string) (PKIEnrollResult, error) {
	keys := keyStoreFor(r.cfgPath)
	var res PKIEnrollResult
	tp := r.config().trustPoint(name)
	if tp == nil {
		return res, fmt.Errorf("no trustpoint %s: configure crypto pki trustpoint %s first", name, name)
	}
	if tp.Enrollment == "" || tp.Enrollment == "terminal" {
		key, gen, err := pkiEnsureKey(keys, *tp)
		if err != nil {
			return res, err
		}
		csr, err := certRequest(*tp, key)
		if err != nil {
			return res, err
		}
		res.CSR, res.KeyGenerated = string(csr), gen
		return res, nil
	}
	now := time.Now()
	if tp.Enrollment == "acme" {
		m := acmeRT.Load()
		if m == nil {
			return res, errors.New("ACME is not running")
		}
		_, kerr := keys.pkiSigner(tp.keyLabel())
		if err := m.enroll(name, false); err != nil {
			return res, err
		}
		if c, err := derCert(acmeOverlay(*tp).Certificate); err == nil {
			s := certStatus(name, "certificate", c, now)
			res.Certificate, res.KeyGenerated, res.Kept = &s, kerr != nil, true
		}
		return res, nil
	}
	cfg, err := r.pkiEdit(req, name, func(cfg *Config, tp *TrustPoint) error {
		key, gen, err := pkiEnsureKey(keys, *tp)
		if err != nil {
			return err
		}
		res.KeyGenerated = gen
		var der []byte
		if tp.Enrollment == "selfsigned" {
			if der, err = selfSign(*tp, key, now); err != nil {
				return err
			}
			tp.CACertificates = nil
		} else {
			iss := cfg.trustPoint(tp.Issuer)
			if iss.Certificate == "" {
				return fmt.Errorf("issuer %s has no certificate: crypto pki enroll %s first", iss.Name, iss.Name)
			}
			ca, err := derCert(iss.Certificate)
			if err != nil {
				return err
			}
			caKey, err := keys.pkiSigner(iss.keyLabel())
			if err != nil {
				return fmt.Errorf("issuer %s: %w", iss.Name, err)
			}
			if der, err = pkiIssueCert(*tp, key.Public(), ca, caKey, now); err != nil {
				return fmt.Errorf("issuer %s: %w", iss.Name, err)
			}
			tp.CACertificates = append([]string{iss.Certificate}, iss.CACertificates...)
		}
		tp.Certificate = base64.StdEncoding.EncodeToString(der)
		return nil
	})
	if err != nil {
		return res, err
	}
	if c, err := derCert(cfg.trustPoint(name).Certificate); err == nil {
		s := certStatus(name, "certificate", c, now)
		res.Certificate = &s
	}
	slog.Info("certificate enrolled", "trustpoint", name, "enrollment", tp.enrollmentText(), "key_generated", res.KeyGenerated)
	return res, nil
}

// pkiImport reads a PEM bundle into a trustpoint. kind "ca" takes CA certificates
// only ("crypto pki authenticate"). kind "pem" takes a private key, if the bundle has
// one, as the trustpoint's key pair; the certificate that matches the key pair is the
// router's certificate and the others are CA certificates.
func (r *Router) pkiImport(req *http.Request, name, kind string, data []byte) (*Config, error) {
	keys := keyStoreFor(r.cfgPath)
	now := time.Now()
	tp0 := r.config().trustPoint(name)
	if tp0 == nil {
		return nil, fmt.Errorf("no trustpoint %s: configure crypto pki trustpoint %s first", name, name)
	}
	if tp0.Enrollment == "acme" {
		return nil, fmt.Errorf("trustpoint %s gets its certificate from an ACME server: crypto pki enroll %s", name, name)
	}
	certs, err := pemCerts(data)
	if err != nil {
		return nil, err
	}
	var newKey crypto.Signer
	if kind == "pem" {
		if k, err := parsePEMKey(data); err == nil {
			newKey = k
		} else if !errors.Is(err, errNoPEMKey) {
			return nil, err
		}
	} else if kind != "ca" {
		return nil, fmt.Errorf("import pem or ca")
	}
	var pub crypto.PublicKey
	if newKey != nil {
		if _, _, err := keys.read(tp0.keyLabel()); err == nil {
			return nil, fmt.Errorf("key %s already exists: crypto key zeroize %s first, or import the certificates without the key", tp0.keyLabel(), tp0.keyLabel())
		}
		pub = newKey.Public()
	} else if k, err := keys.pkiSigner(tp0.keyLabel()); err == nil {
		pub = k.Public()
	}
	var leafPEM, caPEM []byte
	for _, c := range certs {
		b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
		if kind == "pem" && pub != nil && leafPEM == nil && samePublicKey(c.PublicKey, pub) {
			leafPEM = b
		} else {
			caPEM = append(caPEM, b...)
		}
	}
	if newKey != nil && leafPEM == nil {
		return nil, fmt.Errorf("no certificate in the bundle matches its private key")
	}
	cfg, err := r.pkiEdit(req, name, func(_ *Config, tp *TrustPoint) error {
		if len(caPEM) > 0 {
			if err := importCerts(tp, "ca", caPEM, nil, now); err != nil {
				return err
			}
		}
		if leafPEM != nil {
			if err := importCerts(tp, "certificate", leafPEM, pub, now); err != nil {
				return err
			}
		}
		if newKey != nil { // only once the certificates are accepted
			der, err := x509.MarshalPKCS8PrivateKey(newKey)
			if err != nil {
				return err
			}
			kk := keyKindRSA
			if _, ok := newKey.(*ecdsa.PrivateKey); ok {
				kk = keyKindEC
			}
			return keys.write(tp.keyLabel(), kk, der)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slog.Info("certificates imported", "trustpoint", name, "kind", kind, "certificates", len(certs), "key", newKey != nil)
	return cfg, nil
}

// pkiKeyUsers names the trustpoints that use a key, in the configurations given.
func pkiKeyUsers(name string, configs ...*Config) string {
	for _, c := range configs {
		if c == nil || c.PKI == nil {
			continue
		}
		for _, tp := range c.PKI.TrustPoints {
			if tp.keyLabel() == name || tp.ACME != nil && tp.ACME.URL != "" && acmeAccountKey(tp.ACME) == name {
				return tp.Name
			}
		}
	}
	return ""
}

func pkiKeys(keys *keyStore) []storedKey {
	out := []storedKey{}
	for _, k := range keys.list() {
		if k.Kind == keyKindRSA || k.Kind == keyKindEC {
			out = append(out, k)
		}
	}
	return out
}

// PKIKeyStatus is one key pair in "show crypto key mypubkey".
type PKIKeyStatus struct {
	storedKey
	Type      string `json:"type,omitempty"` // RSA 2048, EC P-256
	PublicPEM string `json:"public_pem,omitempty"`
	UsedBy    string `json:"used_by,omitempty"`
}

func (r *Router) registerPKIAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	keys := func() *keyStore { return keyStoreFor(r.cfgPath) }
	body := func(req *http.Request) ([]byte, error) { return io.ReadAll(io.LimitReader(req.Body, 256<<10)) }
	mux.HandleFunc("GET /api/pki/trustpoints", func(w http.ResponseWriter, _ *http.Request) {
		js(w, pkiStatus(r.config(), keys(), time.Now()))
	})
	mux.HandleFunc("GET /api/pki/crls", func(w http.ResponseWriter, _ *http.Request) { js(w, pkiRevocations.status()) })
	mux.Handle("POST /api/pki/crls/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		js(w, map[string]int{"cleared": pkiRevocations.clear(req.URL.Query().Get("trustpoint"))})
	}))
	mux.HandleFunc("GET /api/pki/acme", func(w http.ResponseWriter, _ *http.Request) { js(w, acmeStatus()) })
	mux.HandleFunc("GET /api/pki/keys", func(w http.ResponseWriter, _ *http.Request) {
		out := []PKIKeyStatus{}
		for _, k := range pkiKeys(keys()) {
			st := PKIKeyStatus{storedKey: k, UsedBy: pkiKeyUsers(k.Name, r.config())}
			if s, err := keys().pkiSigner(k.Name); err == nil {
				st.Type = pkiKeyDesc(s.Public())
				if der, err := x509.MarshalPKIXPublicKey(s.Public()); err == nil {
					st.PublicPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
				}
			}
			st.PublicKey = "" // the PEM form is shown instead
			out = append(out, st)
		}
		js(w, out)
	})
	mux.HandleFunc("GET /api/pki/export", func(w http.ResponseWriter, req *http.Request) {
		tp := r.config().trustPoint(req.URL.Query().Get("trustpoint"))
		if tp == nil {
			http.Error(w, "no such trustpoint", http.StatusNotFound)
			return
		}
		leaf, cas, err := acmeOverlay(*tp).certs()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		for _, c := range append([]*x509.Certificate{leaf}, cas...) {
			if c != nil {
				_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
			}
		}
	})
	mux.Handle("POST /api/pki/keys", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		b, err := body(req)
		var k storedKey
		if err == nil {
			if len(b) > 0 {
				k, err = keys().importPKIKey(q.Get("name"), b)
			} else {
				bits, _ := strconv.Atoi(q.Get("bits"))
				k, err = keys().generatePKIKey(q.Get("name"), q.Get("kind"), bits)
			}
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Info("PKI key stored", "name", k.Name, "kind", k.Kind, "imported", len(b) > 0)
		js(w, k)
	}))
	mux.Handle("DELETE /api/pki/keys", localOnly(func(w http.ResponseWriter, req *http.Request) {
		name := req.URL.Query().Get("name")
		kind, _, err := keys().read(name)
		if err == nil && kind != keyKindRSA && kind != keyKindEC {
			err = fmt.Errorf("key %s is a %s key", name, kind)
		}
		if err == nil {
			saved, _ := loadConfig(r.cfgPath)
			if tp := pkiKeyUsers(name, r.config(), saved); tp != "" {
				err = fmt.Errorf("key %s is used by trustpoint %s: remove the trustpoint first", name, tp)
			}
		}
		if err == nil {
			err = keys().remove(name)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Info("PKI key removed", "name", name)
		js(w, map[string]any{"ok": true})
	}))
}

// registerPKIChangeAPI registers enroll and import, which change the running
// configuration: they sit beside the configuration API, outside the lock that API
// readers hold (web.go).
func (r *Router) registerPKIChangeAPI(mux *apiMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	keys := func() *keyStore { return keyStoreFor(r.cfgPath) }
	body := func(req *http.Request) ([]byte, error) { return io.ReadAll(io.LimitReader(req.Body, 256<<10)) }
	fail := func(w http.ResponseWriter, err error) { http.Error(w, err.Error(), cfgErrorCode(err)) }
	mux.Handle("POST /api/pki/enroll", localOnly(func(w http.ResponseWriter, req *http.Request) {
		res, err := r.pkiEnroll(req, req.URL.Query().Get("trustpoint"))
		if err != nil {
			fail(w, err)
			return
		}
		js(w, res)
	}))
	mux.Handle("POST /api/pki/import", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		b, err := body(req)
		var cfg *Config
		if err == nil {
			cfg, err = r.pkiImport(req, q.Get("trustpoint"), q.Get("kind"), b)
		}
		if err != nil {
			fail(w, err)
			return
		}
		js(w, pkiStatus(cfg, keys(), time.Now()))
	}))
}
