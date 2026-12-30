package main

import (
	"log/slog"
	"time"
)

// Coordinated key rotation (docs/wg-mesh-internals.md, "Key rotation").
//
// The rotating site announces its next key and a certificate for it next to the current key
// (inner TLVs 4 and 10), at epoch n with the next key marked n+1. Every other site keeps a
// second WireGuard peer for the next key with no AllowedIPs, so it accepts handshakes with
// either key. After rotation-delay the site switches its devices to the next key and
// advertises it as the current key at epoch n+1. A receiver moves the AllowedIPs to the next
// key as soon as that key has completed a handshake, which does not need a fresh
// advertisement, and so works while every anchor is gone, from the cache.

// effective returns the configuration the advertisement and the devices use right now:
// the configured identity, or during a rotation the next key announced beside it, or after
// the switch the next key as the identity. It also advances the rotation state.
func (w *wgWorker) effective(now time.Time) *Config {
	m := w.cfg.WGMesh
	pub := func(name string) ([32]byte, bool) {
		if name == "" {
			return [32]byte{}, false
		}
		k, err := w.keys.wireguardKey(name)
		if err != nil {
			return [32]byte{}, false
		}
		p, err := wgPublicKey(k)
		return p, err == nil
	}
	nextCert := m.NextCertificate
	if m.SharedSecretKey != "" && m.NextIdentityKey != "" {
		nextCert = sharedNextCertName // issued from the shared secret by sharedMesh
	}
	cur, _ := pub(m.IdentityKey)
	if w.rot != nil && cur == w.rot.Next {
		w.rot = nil // the configuration caught up with the switch
	}
	if m.NextIdentityKey != "" && nextCert != "" && (w.rot == nil || !w.rot.Done) {
		np, ok := pub(m.NextIdentityKey)
		switch {
		case !ok || np == cur:
			if w.rot != nil {
				slog.Warn("wireguard mesh: next key unusable, rotation cancelled")
			}
			w.rot = nil
		case w.rot == nil || w.rot.Next != np:
			w.rot = &wgRotation{Next: np, KeyName: m.NextIdentityKey, CertName: nextCert, Since: now}
			slog.Info("wireguard mesh: announcing the next key", "delay", m.rotationDelay())
		}
	} else if w.rot != nil && !w.rot.Done {
		w.rot = nil // the operator removed the next key before the switch
	}
	cp := *w.cfg
	mm := *m
	cp.WGMesh = &mm
	if w.rot == nil {
		mm.NextIdentityKey, mm.NextCertificate = "", "" // never announce what we cannot rotate to
		return &cp
	}
	if !w.rot.Done && !w.rotHeld && !now.Before(w.rot.Since.Add(m.rotationDelay())) {
		w.rot.Done = true
		slog.Info("wireguard mesh: switching to the next key")
	}
	if w.rot.Done {
		mm.IdentityKey, mm.Certificate = w.rot.KeyName, w.rot.CertName
		mm.NextIdentityKey, mm.NextCertificate = "", ""
	} else {
		mm.NextIdentityKey, mm.NextCertificate = w.rot.KeyName, w.rot.CertName
	}
	return &cp
}
