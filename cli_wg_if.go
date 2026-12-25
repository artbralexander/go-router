package main

// Exec commands of the plain WireGuard interfaces: "show wireguard" and "crypto key".

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func (c *cliCtx) showWireGuard(iface string) error {
	var st []wgIfStatus
	if err := c.get("/api/wireguard", &st); err != nil {
		return err
	}
	found := false
	for _, d := range st {
		if iface != "" && d.Interface != linuxName(iface) {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "interface: %s\n", d.Interface)
		if d.Problem != "" {
			fmt.Fprintf(c.out, "  down: %s\n", d.Problem)
			continue
		}
		fmt.Fprintf(c.out, "  public key: %s\n  listening port: %d\n", d.PublicKey, d.ListenPort)
		switch {
		case d.UnderlayVRF != "" && d.Dataplane == "vpp":
			fmt.Fprintf(c.out, "  underlay: vrf %s\n", d.UnderlayVRF)
		case d.UnderlayVRF != "":
			fmt.Fprintf(c.out, "  underlay: vrf %s (fwmark %#x)\n", d.UnderlayVRF, d.FwMark)
		}
		if d.Dataplane == "vpp" {
			fmt.Fprintln(c.out, "  forwarded by VPP")
		}
		for _, p := range d.Peers {
			name := p.Name
			if name == "" {
				name = "(not configured)"
			}
			endpoint, handshake := p.Endpoint, "never"
			if endpoint == "" {
				endpoint = "(none yet)"
			}
			if !p.LastHandshake.IsZero() {
				handshake = c.now().Sub(p.LastHandshake).Round(time.Second).String() + " ago"
			}
			allowed := strings.Join(p.AllowedIPs, ", ")
			if allowed == "" {
				allowed = "(none)"
			}
			fmt.Fprintf(c.out, "\n  peer: %s\n    public key: %s\n    endpoint: %s\n    allowed ips: %s\n", name, p.PublicKey, endpoint, allowed)
			if p.Established != nil {
				// VPP reports whether the session is up, not when or how much
				state := "not established"
				if *p.Established {
					state = "established"
				}
				fmt.Fprintf(c.out, "    session: %s\n", state)
			} else {
				fmt.Fprintf(c.out, "    latest handshake: %s\n    transfer: %d bytes received, %d bytes sent\n", handshake, p.RxBytes, p.TxBytes)
			}
			if p.Keepalive != 0 {
				fmt.Fprintf(c.out, "    persistent keepalive: every %ds\n", p.Keepalive)
			}
		}
	}
	if !found {
		fmt.Fprintln(c.out, "% No such WireGuard interface is configured")
	}
	return nil
}

func (c *cliCtx) showWireGuardKeys() error {
	var keys []storedKey
	if err := c.get("/api/wireguard/keys", &keys); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Name\tKind\tPublic key")
	for _, k := range keys {
		pub := k.PublicKey
		if k.Error != "" {
			pub = k.Error
		} else if pub == "" {
			pub = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", k.Name, k.Kind, pub)
	}
	return w.Flush()
}

// keyRequest creates (POST) or removes (DELETE) a stored key.
func (c *cliCtx) keyRequest(method, name, kind, body string, v any) error {
	q := url.Values{"name": {name}}
	if kind != "" {
		q.Set("kind", kind)
	}
	cl, base := c.client(cliTimeout)
	req, err := http.NewRequest(method, base+"/api/wireguard/keys?"+q.Encode(), strings.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return errors.New("% " + strings.TrimSpace(string(b)))
	}
	if v == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// addKey generates (b64 empty) or imports a key and prints what can be shown of it.
func (c *cliCtx) addKey(kind, name, b64 string) error {
	if b64 != "" {
		if raw, err := base64.StdEncoding.DecodeString(b64); err != nil || len(raw) != 32 {
			return errors.New("% The key must be 32 bytes in base64")
		}
	}
	var k storedKey
	if err := c.keyRequest(http.MethodPost, name, kind, b64, &k); err != nil {
		return err
	}
	if k.PublicKey != "" {
		fmt.Fprintf(c.out, "Key %s stored. Public key: %s\n", name, k.PublicKey)
	} else {
		fmt.Fprintf(c.out, "Key %s stored.\n", name)
	}
	return nil
}

func wireGuardShowNode() *cliNode {
	return kw("interface", "One interface", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showWireGuard(a[0]) }))
}

// cryptoNode is the exec command tree "crypto key ...".
func cryptoNode() *cliNode {
	name := func(f func(c *cliCtx, a []string) error) *cliNode { return param("WORD", "Key name").do(f) }
	imported := func(kind string) *cliNode {
		return param("WORD", "Key name", param("WORD", "Base64 key").do(func(c *cliCtx, a []string) error { return c.addKey(kind, a[0], a[1]) }))
	}
	return kw("crypto", "Encryption keys", gkmExecNode(), // cli_gkm.go
		kw("key", "Keys in the key store",
			kw("generate", "Create a new key",
				append(pkiKeyGenerateNodes(), // PKI: rsa, ec (cli_pki.go)
					kw("wireguard", "WireGuard private key", name(func(c *cliCtx, a []string) error { return c.addKey(keyKindWireGuard, a[0], "") })))...),
			kw("import", "Store an existing key",
				kw("wireguard", "WireGuard private key", imported(keyKindWireGuard)),
				kw("wireguard-preshared", "Preshared key, the same on both peers", imported(keyKindPreshared)),
				pkiKeyImportNode()), // PKI (cli_pki.go)
			kw("zeroize", "Delete a key",
				append(pkiKeyZeroizeNodes(), // PKI (cli_pki.go)
					kw("wireguard", "WireGuard private or preshared key", name(func(c *cliCtx, a []string) error {
						return c.keyRequest(http.MethodDelete, a[0], "", "", nil)
					})))...)),
		pkiExecNodes()) // PKI: crypto pki enroll, import, export (cli_pki.go)
}
