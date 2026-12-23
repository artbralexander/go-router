# PKI: trustpoints and certificates

The router keeps X.509 certificates in **trustpoints**, as IOS does. A trustpoint names
a key pair and holds two kinds of certificate:

- the router's own certificate, which the router presents (HTTPS for the web UI, the
  client certificate for TLS syslog);
- CA certificates, which vouch for the router's certificate and verify peers (the
  syslog server).

The web UI uses a trustpoint with `ip http secure-trustpoint NAME`, and a TLS syslog
host with `logging host ... transport tls trustpoint NAME`. Nothing else uses
trustpoints yet. A trustpoint does nothing until one of these commands names it.

Only the Go standard library's cryptography is used (`crypto/x509`, `crypto/rsa`,
`crypto/ecdsa`, `crypto/tls`).

## Where things are stored

| What | Where | Shown |
|---|---|---|
| Trustpoint settings | the configuration (`crypto pki trustpoint`) | `show running-config` |
| Certificates | the configuration (`crypto pki certificate chain`, DER in hex as on IOS) | `show running-config`, `show crypto pki certificates` |
| Private keys | the key store, `<config dir>/keys/LABEL`, mode 0600, directory 0700 | never: `show crypto key mypubkey` prints the public key and its fingerprint |

Certificates are public, so they stay readable in the configuration, diffs, archives and
the support archive. Private keys are never part of the configuration, so a configuration
backup or `show running-config` cannot leak them. The key store refuses a key file that
group or others can read. The cost: a configuration restored on another router needs its
keys too. Copy the key files or import the keys again (`crypto key import pem`), or enroll
again.

## Enrollment

`enrollment` says where the router's certificate comes from:

| `enrollment` | `crypto pki enroll NAME` |
|---|---|
| `terminal` (the default) | prints a PKCS#10 request (CSR). Have a CA sign it, then import the certificate with `crypto pki import NAME pem terminal` |
| `selfsigned` | signs a certificate with the trustpoint's own key. It is a CA certificate (basic constraints CA:TRUE), so the trustpoint can also act as a local CA |
| `trustpoint ISSUER` | issues the certificate with another trustpoint's key: a local CA. The issuer's certificate (and its CA certificates) become this trustpoint's CA certificates |

`enroll` generates the key pair first if the key store has none under the trustpoint's
label: RSA 2048 by default, or what `rsakeypair LABEL [2048|3072|4096]` or
`eckeypair LABEL [256|384]` asks for. The certificate goes into the running
configuration; `write memory` keeps it, as on IOS.

Subject and names: `subject-name CN=...,O=...,OU=...,L=...,ST=...,C=..` (default
`CN=<trustpoint name>`; no escapes, quotes or multi-valued names), and one
`subject-alt-name` line per DNS name or IP address. Browsers and `curl` check the name
they connected to against the subject alternative names, not the common name, so list
every name and address the web UI is reached by.

`validity DAYS` (default 365) applies to the certificates the router signs itself. A
certificate a local CA issues never outlives the CA's certificate.

`validity` and `enrollment trustpoint` are not IOS commands: IOS has no lifetime for a
self-signed trustpoint, and issues local certificates through a separate CA server.

## Examples

### HTTPS with a local CA

```text
crypto pki trustpoint ROOT
 enrollment selfsigned
 subject-name CN=Example Router CA,O=Example
 validity 3650
 rsakeypair ROOT 3072
!
crypto pki trustpoint WEB
 enrollment trustpoint ROOT
 subject-name CN=gw.example.net
 subject-alt-name gw.example.net
 subject-alt-name 192.0.2.1
 eckeypair WEB 256
!
ip http server 0.0.0.0:443
ip http secure-server
ip http secure-trustpoint WEB
```

Then, in exec mode:

```text
gw# crypto pki enroll ROOT
gw# crypto pki enroll WEB
gw# crypto pki export ROOT pem terminal      ! give this certificate to the browsers
gw# write memory
```

`curl --cacert root.pem https://192.0.2.1/` now verifies the router. To renew the web
certificate, run `crypto pki enroll WEB` again: the web UI serves the new certificate
from the next connection on, without a restart.

### A certificate from an outside CA

```text
crypto pki trustpoint EXT
 subject-name CN=gw.example.net
 subject-alt-name gw.example.net
 rsakeypair EXT 2048
```

```text
gw# crypto pki enroll EXT                    ! prints the CSR; the CA signs it
gw# crypto pki import EXT pem url /tmp/signed.pem
```

`crypto pki import NAME pem terminal|url PATH` reads a PEM bundle: the certificate that
matches the trustpoint's key pair becomes the router's certificate, every other
certificate a CA certificate. If the bundle also holds a private key (PKCS#8, PKCS#1 or
SEC 1, not encrypted), that key becomes the trustpoint's key pair, which must not exist
yet; the certificate must match it. `terminal` reads pasted text up to a line saying
`quit`; `url` reads a file on the router.

`crypto pki authenticate NAME` (pasted) and `crypto pki import NAME ca terminal|url PATH`
take CA certificates only, for example the CA of a syslog server.

### TLS syslog with mutual authentication

```text
crypto pki trustpoint LOGS
 subject-name CN=gw.example.net
 eckeypair LOGS
!
logging host logs.example.net transport tls trustpoint LOGS
```

```text
gw# crypto pki enroll LOGS                   ! CSR for the logging CA
gw# crypto pki import LOGS pem url /tmp/logs-bundle.pem   ! router certificate + the CA
```

The trustpoint's CA certificates verify the server (instead of the system's roots), for
the host name or address given. When the trustpoint has a certificate of its own, the
router presents it as a client certificate (mutual TLS). A trustpoint with only CA
certificates verifies the server and presents nothing. `trustpoint` and `ca-file`
exclude each other. A changed certificate is used from the next connection; the open
connection keeps the old one.

## Validation and expiry

Refused when the configuration is loaded or changed:

- a certificate that does not parse, or a router certificate that does not chain to the
  trustpoint's CA certificates;
- an unknown issuer, a trustpoint that issues its own certificate, or an issuer that is
  itself `enrollment trustpoint` (one level of local CA);
- a subject, alternative name, key size or validity out of range;
- `ip http secure-trustpoint` or `logging host ... trustpoint` naming no trustpoint.

The clock is not consulted here: an expired certificate never stops the router from
booting.

Refused when imported: an expired or not yet valid certificate (`certificate "CN=..."
expired on 2026-01-01T00:00:00Z`), a router certificate that does not match the key
pair, a CA certificate that is not a CA, CA certificates the existing router certificate
does not chain to.

Refused when used: the web UI does not start HTTPS, and a syslog TLS connection is not
made, with a certificate that is missing, expired or not yet valid, or whose key pair
is missing or does not match. A configuration change that would start the web UI this
way is rolled back with that message.

The router checks every certificate when the PKI configuration changes and once a day:
an expired certificate is logged at error level (`certificate expired: renew it`), one
that expires within 30 days at warning level (`certificate expires soon`).
`show crypto pki certificates` shows each certificate's status (`valid`, `expiring`,
`expired`, `not yet valid`) and the days left.

## Revocation

`revocation-check` in a trustpoint says whether the certificates of others are checked for
having been revoked: those of [IPsec](ipsec.md#certificates) peers, and that of a TLS
syslog server. **It is off by default.**

```
crypto pki trustpoint CORP
 revocation-check crl ocsp none
```

| Command | Meaning |
|---|---|
| `revocation-check crl\|ocsp\|none...` | the methods, in the order they are tried. The first that gives an answer counts. `none` accepts, and can only be the last |
| `crl query URL` | the CA's revocation list, instead of the addresses in the certificates |
| `ocsp url URL` | the CA's OCSP responder, likewise |
| `vrf NAME` | the VRF in which both are reached |

- **Without `none`, a certificate that cannot be checked is refused**: when the server is
  down, no new IPsec session comes up. With `none` it is accepted then, so somebody who can
  block the way to the server can use a revoked certificate. A certificate *known* to be
  revoked is refused in both cases.
- If the server can only be reached through the tunnel that needs the check, use `none` or
  another way (`vrf`).
- Every certificate below a CA certificate of the trustpoint is checked, with the list or
  responder of its own issuer. The certificates in the trustpoint itself are not: delete
  them there.
- Lists and answers must be signed by the issuer (OCSP: or by a responder that the issuer
  has certified for this), with SHA-2, and be within their dates, so the router's clock must be
  right. Refused as well: delta and indirect CRLs, lists with unknown critical extensions, and a
  list for other certificates than the one in question (partitioned CRLs).
- They are fetched over HTTP or HTTPS, not LDAP: within 10 seconds per server, lists up to 32
  MB. Plain HTTP is usual and safe, as they are signed; an observer sees whose certificate is
  asked about with OCSP.
- A list or answer is used until its next update, but asked for again after an hour if it is
  in use. After a failure the server is left alone for a minute.
- IPsec sessions that are up are checked every five minutes and closed when the certificate
  turns out to be revoked. So it takes up to 65 minutes from the CA's publication
  until the peer is locked out; `clear crypto pki crls` makes it 5. An unreachable server
  does not end a session.
- An OCSP answer without the request's nonce is accepted, as many responders have
  prepared answers: somebody on the path can repeat an old answer until its next update.

`show crypto pki crls` shows what is in the cache, until when, and the last error.

## Keys

```text
crypto key generate rsa label NAME [modulus 2048|3072|4096]
crypto key generate ec keysize 256|384 label NAME
crypto key import pem NAME terminal | url PATH
crypto key zeroize rsa|ec NAME
show crypto key mypubkey [rsa|ec]
```

RSA keys shorter than 2048 bits, EC curves other than P-256 and P-384, and encrypted
PEM keys are refused. `zeroize` refuses a key that a trustpoint in the running or the
saved configuration uses. Generating, importing, enrolling and zeroizing are local
operations: the HTTP API answers them only on the local socket.

## Commands

| Command | Mode | Purpose |
|---|---|---|
| `crypto pki trustpoint NAME` | config | define a trustpoint (sub-mode `ca-trustpoint`) |
| ` enrollment selfsigned\|terminal\|trustpoint ISSUER` | trustpoint | where the certificate comes from |
| ` subject-name DN` | trustpoint | subject of requests and certificates |
| ` subject-alt-name NAME\|ADDRESS` | trustpoint | one alternative name per line |
| ` validity DAYS` | trustpoint | lifetime of certificates the router signs (1-36500, default 365) |
| ` rsakeypair LABEL [MODULUS]`, ` eckeypair LABEL [SIZE]` | trustpoint | the key pair; the label defaults to the trustpoint name |
| ` revocation-check METHOD...`, ` crl query URL`, ` ocsp url URL`, ` vrf NAME` | trustpoint | [revocation](#revocation) of the certificates of others |
| `crypto pki certificate chain NAME` | config | the trustpoint's certificates, written by enroll and import |
| ` certificate [ca\|self-signed] SERIAL` then hex lines and `quit` | chain | one certificate |
| `ip http secure-trustpoint NAME` | config | the web UI's certificate (with `ip http secure-server`) |
| `logging host H transport tls [port N] trustpoint NAME` | config | TLS syslog verified by and authenticated with the trustpoint |
| `crypto pki enroll NAME` | exec | sign (selfsigned, local CA) or print a CSR (terminal) |
| `crypto pki import NAME pem\|ca terminal\|url PATH` | exec | import certificates (and a key) |
| `crypto pki authenticate NAME` | exec | paste CA certificates |
| `crypto pki export NAME pem terminal` | exec | print the certificates |
| `show crypto pki certificates [NAME]` | exec | certificates, expiry, fingerprints |
| `show crypto pki trustpoints` | exec | enrollment, key pair state, users |
| `show crypto pki crls`, `clear crypto pki crls` | exec | the cache of revocation lists and OCSP answers |

JSON: `"pki": {"trustpoints": [{"name", "enrollment", "issuer", "subject_name",
"subject_alt_names", "validity_days", "key_pair", "key_type", "key_size", "certificate",
"ca_certificates", "revocation_check", "crl_url", "ocsp_url", "vrf"}]}` (certificates in base64 DER), `"web": {"trustpoint": NAME}`,
`"system": {"logging": {"hosts": [{"transport": "tls", "trustpoint": NAME}]}}`.

## Dataplanes

PKI is control plane only: the web UI and syslog are the router's own connections, the
same on the kernel and the VPP dataplane.

## Limits

- No SCEP/EST/ACME enrollment. The local CA publishes no revocation list of its own.
- One level of local CA; no intermediate CA signed by a local CA.
- Encrypted PEM keys are refused; decrypt them before the import.
- Certificates of BGP, RPKI and the WireGuard mesh do not come from trustpoints. Those of
  [IPsec](ipsec.md#certificates) do.
