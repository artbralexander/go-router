# PKI: trustpoints and certificates

The router keeps X.509 certificates in **trustpoints**, as IOS does. A trustpoint names
a key pair and holds two kinds of certificate:

- the router's own certificate, which the router presents (HTTPS for the web UI, the
  client certificate for TLS syslog);
- CA certificates, which vouch for the router's certificate and verify peers (the
  syslog server).

The web UI uses a trustpoint with `ip http secure-trustpoint NAME`, and a TLS syslog
host with `logging host ... transport tls trustpoint NAME`. [Address lists](firewall.md)
and [ACME](#acme-lets-encrypt) use one's CA certificates to verify their server. A trustpoint does nothing until one of these commands names it.

Only the Go standard library's cryptography is used (`crypto/x509`, `crypto/rsa`,
`crypto/ecdsa`, `crypto/tls`).

## Where things are stored

| What | Where | Shown |
|---|---|---|
| Trustpoint settings | the configuration (`crypto pki trustpoint`) | `show running-config` |
| Certificates from an ACME server, their schedule | `<config dir>/acme/`, mode 0600 | `show crypto pki certificates`, `show crypto pki acme` |
| Other certificates | the configuration (`crypto pki certificate chain`, DER in hex as on IOS) | `show running-config`, `show crypto pki certificates` |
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
| `protocol acme ...` | orders a certificate from an ACME server, see [ACME](#acme-lets-encrypt) |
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

## ACME (Let's Encrypt)

With `enrollment protocol acme` a trustpoint gets its certificate from an ACME server
(RFC 8555): Let's Encrypt, another public CA, or a private one such as step-ca. With
`auto-enroll` the router also asks for the first certificate by itself and renews it.
Nothing is sent to any CA before both a URL and either `auto-enroll` or
`crypto pki enroll` ask for it.

```text
crypto pki trustpoint WEB
 enrollment protocol acme url letsencrypt
 enrollment protocol acme terms-of-service agreed
 enrollment protocol acme contact admin@example.com
 subject-alt-name gw.example.net
 eckeypair WEB 256
 auto-enroll
!
ip http server 0.0.0.0:443
ip http secure-server
ip http secure-trustpoint WEB
```

Type the `ip http` lines once `show crypto pki acme` says `valid`: HTTPS refuses to start
with a trustpoint that has no certificate yet. Type `auto-enroll` after the names, because
the first order goes out as soon as it is there. Try a new setup against the CA's staging
directory first (Let's Encrypt:
`https://acme-staging-v02.api.letsencrypt.org/directory`): its limits are generous. A change
of the URL replaces the certificate.

| Line | Meaning | Default |
|---|---|---|
| ` enrollment protocol acme url URL\|letsencrypt` | The CA's directory, `https` only. `letsencrypt` is its production directory | none |
| ` enrollment protocol acme authentication http01` | The CA connects to TCP port 80 of every name | this one |
| ` enrollment protocol acme authentication dns01 METHOD [delay SECONDS]` | The router writes a TXT record with the [`ip ddns update method`](dns.md) METHOD, which must have DDNS (RFC 2136) parameters. `delay` is the time the zone's secondary servers get to follow | delay 15 |
| ` enrollment protocol acme terms-of-service agreed` | You have read and accept the CA's terms. Without it the router registers no account with a CA that has terms, and the error names their address | not agreed |
| ` enrollment protocol acme contact EMAIL` | Mail address the CA gets for the account | none sent |
| ` enrollment protocol acme eab KEY-ID KEY` | External account binding, which some CAs hand out with an account. The key is a secret and hidden like the others | none |
| ` enrollment protocol acme ca-trustpoint NAME` | CA certificates that verify the ACME server itself, for a private CA | the system's |
| ` auto-enroll [PERCENT]` | Enroll and renew by itself, after PERCENT (10-95) of the certificate's lifetime | off; 66 without a number |
| ` vrf NAME` | VRF of the connections to the CA, of its DNS updates, and of the port 80 listener; also of [CRL and OCSP](#revocation) requests | global table |
| ` source interface IF` | Whose address the connections to the CA (and for CRLs and OCSP) use | by route |

The names are the `subject-alt-name` lines, or without any the `CN` of `subject-name`. The
rest of the subject is not sent: public CAs ignore it. An IP address can be certified with
`http01` where the CA offers it. A wildcard (`*.example.net`) needs `dns01`.

`enrollment protocol acme ...`, `auto-enroll`, `vrf` and `source interface` follow Cisco (ASA
has ACME, IOS the others). `terms-of-service`, `contact`, `eab` and `dns01` have no Cisco
form.

### Which challenge

- **`http01`** needs every name to resolve to the router and TCP port 80 to reach it from the
  internet. The router listens on port 80, and its firewall accepts port 80, only while the
  CA validates, a few seconds per certificate, and answers nothing but the challenge. Your
  own `deny` entries still come first. When the web UI has port 80 with plain HTTP, the web
  UI answers the challenge, before its login.
  It cannot work when port 80 is forwarded to an inside host, when the web UI has port 80
  with HTTPS, an access class, or in another VRF (the attempt then ends before the CA is
  asked), or behind a carrier's NAT.
- **`dns01`** needs no open port and works for a router that the internet cannot reach. The
  zone's primary server must take RFC 2136 updates for `_acme-challenge.NAME`:

  ```text
  ip ddns update method ZONE
   DDNS
    server 192.0.2.53
    zone example.net
    key acme.example.net hmac-sha256 BASE64KEY
  !
  crypto pki trustpoint WEB
   enrollment protocol acme url letsencrypt
   enrollment protocol acme authentication dns01 ZONE
   ...
  ```

  Allow the key to change TXT records of the `_acme-challenge` names only. The record is
  removed after the validation; other TXT records of the name stay.

### Where the certificate is

An ACME certificate is not in the configuration. It is replaced every few weeks without
anyone typing `write memory`; it adds no revision, and a configuration lock or a confirmed
commit does not stop it. It is in `<config dir>/acme/NAME.json` with its schedule, mode 0600,
and the account's address in `acme/account-ID.json`. The private keys are in the key store:
the trustpoint's own, and the account key `acme-ID`. `show crypto pki certificates`,
`crypto pki export` and every user of the trustpoint read the certificate from there; the web
UI serves a renewed one from the next connection on. If the configuration has a certificate
chain for the trustpoint, from before, that one serves until the first ACME certificate.

### Backup and restore

**A backup of the configuration contains neither the certificate nor the private keys**: not
the trustpoint's key, not the ACME account key, not the renewal schedule. That holds for
`copy running-config`, the archive and its remote copies, revisions, and configuration
synchronisation between HA routers. They are in two directories next to the configuration
file, `keys/` and `acme/`. Both hold what a router needs to be itself, so keep a copy of them
as secret as the keys are. An `archive` upload does not include them.

After a restore:

| What you have | What to do |
|---|---|
| The configuration, `keys/` and `acme/` | With the router stopped, put all three back (owner root, files 0600, directories 0700). It serves the same certificate and orders nothing |
| Only the configuration, with `auto-enroll` | Nothing, if the CA can validate this router: at the start it makes new keys, registers a new account and orders a certificate, usually within a minute. With `ip http secure-trustpoint` the web UI is not reachable until then; use the console or SSH |
| Only the configuration, without `auto-enroll` | `crypto pki enroll NAME` for each ACME trustpoint; then the web UI starts by itself |
| Only the configuration, and the CA wants an external account (`eab`) | The new account needs a key ID the CA accepts again; many accept each one once. Get a new one if the CA refuses it. A backup with the secrets hidden does not have the key at all |

`configure replace` with `ip http secure-trustpoint NAME` on a running router that has no
certificate for NAME is refused, because the web UI could not start: enroll first, then add
that line.

Restoring again and again without `acme/` orders a new certificate each time, and the CA's
limits count them (Let's Encrypt: 5 in 7 days for the same names). `show crypto pki acme`
shows it.

### HA pairs

[Configuration synchronisation](ha.md#configuration-synchronisation) never copies trustpoints,
keys, certificates or `ip ddns update method`: configure the trustpoint on both routers. Each
has its own account, key pair, certificate and schedule, and a synchronised change neither
touches them nor causes an order.

- For a name that resolves to the **virtual address**, use `dns01`. The CA reaches only the
  master over `http01`, so the backup's attempts fail, at most one a day after the first few,
  and it may have no valid certificate when it takes over. With `dns01` both can order at the
  same time: each adds and removes only its own TXT record.
- For a name of each router's **own address**, `http01` works on both.
- Two certificates for the same name count twice in the CA's limits.
- A synchronised section that names a trustpoint (`logging host ... trustpoint`, section
  `logging`) needs a trustpoint of that name on both routers, or the peer refuses the change.

### Renewal and failures

A new certificate replaces the one in use only after the router has checked that it is for
the trustpoint's key pair, covers every name, is valid now and chains to the certificates that
came with it. Whatever fails, the certificate in use stays.

| Situation | Next automatic attempt |
|---|---|
| Certificate issued | `auto-enroll` percent of the time from its arrival to its expiry, up to 2 % of the lifetime (at most 6 hours) earlier |
| The CA refused, or validation failed | after 10 minutes, then 1, 4, 12 and 24 hours |
| The CA was not reached, or something on the router is missing | after 15 seconds, doubling up to an hour |
| The CA says when to come back (`Retry-After`, `rateLimited`) | not before that; `crypto pki enroll` is refused until then too |
| URL, name or key pair changed after a certificate was issued | at once, unless that attempt failed before or the CA asked to wait |
| Any ACME setting changed after a failure, or the server, zone or key of the `dns01` update method | at once (one attempt), unless the CA asked to wait |

All of it is on disk, so a restart neither asks again nor forgets to wait, and an order that
a restart interrupted is finished instead of placed again. So a mistake costs at most about
ten orders in the first week. `crypto pki enroll NAME` orders at once, also when the
certificate is still good: CAs limit certificates for the same names (Let's Encrypt: 5 in 7
days).

A failed attempt is logged as a warning, and as an error once less than a sixth of the
lifetime is left. The `certificate expires soon` warning is left out for trustpoints with
`auto-enroll`.

When an ACME trustpoint is removed its key and its certificate stay on disk, so that a rollback
does not cost an order. The file goes at a later start, once the certificate has expired and
ACME is in use.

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
| `vrf NAME` | the VRF in which both are reached; `source interface IF` sets the address used. The same settings as for [ACME](#acme-lets-encrypt) |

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
| ` enrollment protocol acme ...`, ` auto-enroll [PERCENT]`, ` vrf NAME`, ` source interface IF` | trustpoint | [ACME](#acme-lets-encrypt) |
| ` subject-name DN` | trustpoint | subject of requests and certificates |
| ` subject-alt-name NAME\|ADDRESS` | trustpoint | one alternative name per line |
| ` validity DAYS` | trustpoint | lifetime of certificates the router signs (1-36500, default 365) |
| ` rsakeypair LABEL [MODULUS]`, ` eckeypair LABEL [SIZE]` | trustpoint | the key pair; the label defaults to the trustpoint name |
| ` revocation-check METHOD...`, ` crl query URL`, ` ocsp url URL` | trustpoint | [revocation](#revocation) of the certificates of others |
| `crypto pki certificate chain NAME` | config | the trustpoint's certificates, written by enroll and import; `no crypto pki trustpoint NAME` removes them too |
| ` certificate [ca\|self-signed] SERIAL` then hex lines and `quit` | chain | one certificate |
| `ip http secure-trustpoint NAME` | config | the web UI's certificate (with `ip http secure-server`) |
| `logging host H transport tls [port N] trustpoint NAME` | config | TLS syslog verified by and authenticated with the trustpoint |
| `crypto pki enroll NAME` | exec | sign (selfsigned, local CA), print a CSR (terminal) or order a certificate now (acme) |
| `crypto pki import NAME pem\|ca terminal\|url PATH` | exec | import certificates (and a key) |
| `crypto pki authenticate NAME` | exec | paste CA certificates |
| `crypto pki export NAME pem terminal` | exec | print the certificates |
| `show crypto pki certificates [NAME]` | exec | certificates, expiry, fingerprints |
| `show crypto pki acme [NAME]` | exec | ACME: certificate, next attempt and why, last error |
| `show crypto pki trustpoints` | exec | enrollment, key pair state, users |
| `show crypto pki crls`, `clear crypto pki crls` | exec | the cache of revocation lists and OCSP answers |

JSON: `"pki": {"trustpoints": [{"name", "enrollment", "issuer", "subject_name",
"subject_alt_names", "validity_days", "key_pair", "key_type", "key_size", "certificate",
"ca_certificates", "revocation_check", "crl_url", "ocsp_url", "acme":
{"url", "authentication", "ddns_method", "dns_delay", "contact", "terms_agreed", "eab_key_id",
"eab_key", "ca_trustpoint"}, "auto_enroll", "vrf", "source_interface"}]}` (`"enrollment": "acme"`) (certificates in base64 DER), `"web": {"trustpoint": NAME}`,
`"system": {"logging": {"hosts": [{"transport": "tls", "trustpoint": NAME}]}}`.

## Dataplanes

PKI is control plane only: the web UI, syslog and ACME are the router's own connections, the
same on the kernel and the VPP dataplane. The `http01` challenge also reaches the router on a
port that VPP forwards, in the global table and in a VRF, and the port stays in VPP:
`bash lab/vpp/verify.sh services` checks it against Pebble. `dns01`, renewal and restarts are
checked on the kernel dataplane only (`lab/acme/verify.sh`); they use no port of their own.

## Limits

- No SCEP or EST enrollment. The local CA publishes no revocation list of its own.
- ACME: the key pair stays the same at a renewal; `tls-alpn-01`, renewal information (RFC
  9773), revocation and closing an account are not there. A `_acme-challenge` name that is a
  CNAME into another zone is not followed: the update goes to the method's zone under the
  original name. A crash in the middle of a `dns01` validation can leave a TXT record behind.
- The two routers of an [HA pair](#ha-pairs) order separately.
- One level of local CA; no intermediate CA signed by a local CA.
- Encrypted PEM keys are refused; decrypt them before the import.
- Certificates of BGP, RPKI and the WireGuard mesh do not come from trustpoints. Those of
  [IPsec](ipsec.md#certificates) do.
