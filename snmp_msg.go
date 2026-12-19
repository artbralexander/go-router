package main

// SNMP on the wire (docs/monitoring.md): a BER (X.690) subset, SNMPv1/v2c
// community messages (RFC 1157, RFC 3416), SNMPv3 messages with the User-based
// Security Model (RFC 3412, RFC 3414): key localization, HMAC-MD5-96,
// HMAC-SHA-96 authentication, AES-128 CFB
// privacy (RFC 3826). Portable and free of I/O, so it is tested everywhere; the
// agent is in snmp_agent.go.

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

// BER tags.
const (
	berInteger   = 0x02
	berOctets    = 0x04
	berNull      = 0x05
	berOID       = 0x06
	berSequence  = 0x30
	berIPAddress = 0x40
	berCounter32 = 0x41
	berGauge32   = 0x42
	berTimeTicks = 0x43
	berOpaque    = 0x44
	berCounter64 = 0x46
	// varbind exceptions (RFC 3416)
	berNoSuchObject   = 0x80
	berNoSuchInstance = 0x81
	berEndOfMibView   = 0x82
)

// PDU types.
const (
	pduGet      = 0xa0
	pduGetNext  = 0xa1
	pduResponse = 0xa2
	pduSet      = 0xa3
	pduTrapV1   = 0xa4
	pduGetBulk  = 0xa5
	pduInform   = 0xa6
	pduTrapV2   = 0xa7
	pduReport   = 0xa8
)

// error-status values.
const (
	snmpNoError       = 0
	snmpTooBig        = 1
	snmpNoSuchName    = 2 // SNMPv1
	snmpGenErr        = 5
	snmpNoAccess      = 6
	snmpNotWritable   = 17
	snmpAuthorization = 16
)

// msgFlags bits (RFC 3412).
const (
	flagAuth       = 1
	flagPriv       = 2
	flagReportable = 4
)

const usmSecurityModel = 3

var errBER = errors.New("snmp: malformed BER")

// ---------------------------------------------------------------- OIDs

// oid is an object identifier.
type oid []uint32

func parseOID(s string) (oid, error) {
	s = strings.TrimPrefix(s, ".")
	if s == "" {
		return nil, fmt.Errorf("empty OID")
	}
	var o oid
	for _, p := range strings.Split(s, ".") {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("bad OID %q", s)
		}
		o = append(o, uint32(n))
	}
	return o, nil
}

func mustOID(s string) oid {
	o, err := parseOID(s)
	if err != nil {
		panic(err)
	}
	return o
}

func (o oid) String() string {
	var b strings.Builder
	for i, n := range o {
		if i > 0 {
			b.WriteByte('.')
		}
		b.WriteString(strconv.FormatUint(uint64(n), 10))
	}
	return b.String()
}

// cmp orders OIDs lexicographically, as SNMP walks them.
func (o oid) cmp(p oid) int {
	for i := 0; i < len(o) && i < len(p); i++ {
		if o[i] != p[i] {
			if o[i] < p[i] {
				return -1
			}
			return 1
		}
	}
	return len(o) - len(p)
}

func (o oid) hasPrefix(p oid) bool { return len(o) >= len(p) && o[:len(p)].cmp(p) == 0 }

// add returns o followed by more sub-identifiers, in a new slice.
func (o oid) add(more ...uint32) oid {
	out := make(oid, 0, len(o)+len(more))
	return append(append(out, o...), more...)
}

// ---------------------------------------------------------------- values

// snmpValue is one varbind value: Type is its BER tag.
type snmpValue struct {
	Type  byte
	Int   int64  // INTEGER
	Uint  uint64 // Counter32, Gauge32, TimeTicks, Counter64
	Bytes []byte // OCTET STRING, IpAddress, Opaque
	OID   oid
}

func vInt(n int64) snmpValue          { return snmpValue{Type: berInteger, Int: n} }
func vStr(s string) snmpValue         { return snmpValue{Type: berOctets, Bytes: []byte(s)} }
func vBytes(b []byte) snmpValue       { return snmpValue{Type: berOctets, Bytes: b} }
func vOID(o oid) snmpValue            { return snmpValue{Type: berOID, OID: o} }
func vCounter32(n uint64) snmpValue   { return snmpValue{Type: berCounter32, Uint: n & 0xffffffff} }
func vGauge(n uint64) snmpValue       { return snmpValue{Type: berGauge32, Uint: min(n, 0xffffffff)} }
func vTicks(n uint64) snmpValue       { return snmpValue{Type: berTimeTicks, Uint: n & 0xffffffff} }
func vCounter64(n uint64) snmpValue   { return snmpValue{Type: berCounter64, Uint: n} }
func vIP(a [4]byte) snmpValue         { return snmpValue{Type: berIPAddress, Bytes: a[:]} }
func vException(tag byte) snmpValue   { return snmpValue{Type: tag} }
func (v snmpValue) isException() bool { return v.Type >= berNoSuchObject && v.Type <= berEndOfMibView }

func (v snmpValue) String() string {
	switch v.Type {
	case berInteger:
		return strconv.FormatInt(v.Int, 10)
	case berOctets, berOpaque:
		return strconv.Quote(string(v.Bytes))
	case berOID:
		return v.OID.String()
	case berIPAddress:
		if len(v.Bytes) == 4 {
			return fmt.Sprintf("%d.%d.%d.%d", v.Bytes[0], v.Bytes[1], v.Bytes[2], v.Bytes[3])
		}
	case berCounter32, berGauge32, berTimeTicks, berCounter64:
		return strconv.FormatUint(v.Uint, 10)
	case berNull:
		return "NULL"
	case berNoSuchObject:
		return "noSuchObject"
	case berNoSuchInstance:
		return "noSuchInstance"
	case berEndOfMibView:
		return "endOfMibView"
	}
	return fmt.Sprintf("type 0x%02x", v.Type)
}

// varBind is a name and its value.
type varBind struct {
	Name  oid
	Value snmpValue
}

// snmpPDU is a PDU. For GetBulk, ErrorStatus and ErrorIndex carry
// non-repeaters and max-repetitions.
type snmpPDU struct {
	Type        byte
	RequestID   int32
	ErrorStatus int
	ErrorIndex  int
	VarBinds    []varBind
}

// usmParams are UsmSecurityParameters (RFC 3414 section 2.4).
type usmParams struct {
	EngineID   []byte
	Boots      int32
	Time       int32
	User       []byte
	AuthParams []byte
	PrivParams []byte
}

// snmpMessage is a decoded message. Version is 0 (v1), 1 (v2c) or 3.
type snmpMessage struct {
	Version   int
	Community []byte
	// SNMPv3
	MsgID       int32
	MaxSize     int32
	Flags       byte
	SecModel    int
	Sec         usmParams
	ContextID   []byte
	ContextName []byte
	Encrypted   []byte // the scoped PDU while it is still encrypted
	authOff     int    // where the authentication parameters are in the raw message
	PDU         snmpPDU
}

// ---------------------------------------------------------------- BER decoding

// berNext splits the first TLV off b.
func berNext(b []byte) (tag byte, val, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBER
	}
	tag = b[0]
	if tag&0x1f == 0x1f { // multi-byte tags are not used by SNMP
		return 0, nil, nil, errBER
	}
	n, i := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, errBER
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		if n < 0 {
			return 0, nil, nil, errBER
		}
		i += k
	}
	if n > len(b)-i {
		return 0, nil, nil, errBER
	}
	return tag, b[i : i+n], b[i+n:], nil
}

// berExpect reads a TLV that must carry tag.
func berExpect(b []byte, tag byte) (val, rest []byte, err error) {
	t, v, r, err := berNext(b)
	if err != nil {
		return nil, nil, err
	}
	if t != tag {
		return nil, nil, fmt.Errorf("snmp: tag 0x%02x where 0x%02x was expected", t, tag)
	}
	return v, r, nil
}

func berInt(v []byte) (int64, error) {
	if len(v) == 0 || len(v) > 8 {
		return 0, errBER
	}
	n := int64(int8(v[0]))
	for _, c := range v[1:] {
		n = n<<8 | int64(c)
	}
	return n, nil
}

func berUint(v []byte) (uint64, error) {
	if len(v) == 0 || len(v) > 9 || len(v) == 9 && v[0] != 0 {
		return 0, errBER
	}
	var n uint64
	for _, c := range v {
		n = n<<8 | uint64(c)
	}
	return n, nil
}

func berReadInt(b []byte) (int64, []byte, error) {
	v, rest, err := berExpect(b, berInteger)
	if err != nil {
		return 0, nil, err
	}
	n, err := berInt(v)
	return n, rest, err
}

func berDecodeOID(v []byte) (oid, error) {
	if len(v) == 0 || len(v) > 512 {
		return nil, errBER
	}
	var o oid
	var n uint64
	for i, c := range v {
		n = n<<7 | uint64(c&0x7f)
		if n > 0xffffffff {
			return nil, errBER
		}
		if c&0x80 != 0 {
			if i == len(v)-1 {
				return nil, errBER
			}
			continue
		}
		if len(o) == 0 {
			switch {
			case n < 40:
				o = append(o, 0, uint32(n))
			case n < 80:
				o = append(o, 1, uint32(n-40))
			default:
				o = append(o, 2, uint32(n-80))
			}
		} else {
			o = append(o, uint32(n))
		}
		n = 0
	}
	return o, nil
}

func berDecodeValue(tag byte, v []byte) (snmpValue, error) {
	out := snmpValue{Type: tag}
	var err error
	switch tag {
	case berInteger:
		out.Int, err = berInt(v)
	case berOctets, berOpaque:
		out.Bytes = v
	case berIPAddress:
		if len(v) != 4 {
			return out, errBER
		}
		out.Bytes = v
	case berNull, berNoSuchObject, berNoSuchInstance, berEndOfMibView:
		if len(v) != 0 {
			return out, errBER
		}
	case berOID:
		out.OID, err = berDecodeOID(v)
	case berCounter32, berGauge32, berTimeTicks:
		out.Uint, err = berUint(v)
		if err == nil && out.Uint > 0xffffffff {
			err = errBER
		}
	case berCounter64:
		out.Uint, err = berUint(v)
	default:
		return out, fmt.Errorf("snmp: value type 0x%02x", tag)
	}
	return out, err
}

func decodePDU(b []byte) (p snmpPDU, err error) {
	t, body, _, err := berNext(b)
	if err != nil {
		return p, err
	}
	if t < pduGet || t > pduReport {
		return p, fmt.Errorf("snmp: PDU type 0x%02x", t)
	}
	p.Type = t
	if t == pduTrapV1 {
		return p, errors.New("snmp: SNMPv1 traps are not accepted")
	}
	var n int64
	if n, body, err = berReadInt(body); err != nil {
		return p, err
	}
	p.RequestID = int32(n)
	if n, body, err = berReadInt(body); err != nil {
		return p, err
	}
	p.ErrorStatus = int(min(max(n, 0), 1<<20))
	if n, body, err = berReadInt(body); err != nil {
		return p, err
	}
	p.ErrorIndex = int(min(max(n, 0), 1<<20))
	vbs, _, err := berExpect(body, berSequence)
	if err != nil {
		return p, err
	}
	for len(vbs) > 0 {
		var vb []byte
		if vb, vbs, err = berExpect(vbs, berSequence); err != nil {
			return p, err
		}
		name, rest, err := berExpect(vb, berOID)
		if err != nil {
			return p, err
		}
		o, err := berDecodeOID(name)
		if err != nil {
			return p, err
		}
		tag, val, _, err := berNext(rest)
		if err != nil {
			return p, err
		}
		v, err := berDecodeValue(tag, val)
		if err != nil {
			return p, err
		}
		if len(p.VarBinds) >= 1024 {
			return p, errors.New("snmp: too many varbinds")
		}
		p.VarBinds = append(p.VarBinds, varBind{o, v})
	}
	return p, nil
}

// offsetIn is where sub, a slice of whole, starts in it.
func offsetIn(whole, sub []byte) int { return cap(whole) - cap(sub) }

// decodeSNMP reads a message. An SNMPv3 message with privacy keeps its scoped PDU
// in Encrypted; decodeScopedPDU reads it once decrypted.
func decodeSNMP(raw []byte) (m snmpMessage, err error) {
	defer recoverInput("snmp message", &err)
	body, _, err := berExpect(raw, berSequence)
	if err != nil {
		return m, err
	}
	ver, body, err := berReadInt(body)
	if err != nil {
		return m, err
	}
	switch ver {
	case 0, 1:
		m.Version = int(ver)
		if m.Community, body, err = berExpect(body, berOctets); err != nil {
			return m, err
		}
		m.PDU, err = decodePDU(body)
		return m, err
	case 3:
		m.Version = 3
	default:
		return m, fmt.Errorf("snmp: version %d", ver)
	}
	g, body, err := berExpect(body, berSequence)
	if err != nil {
		return m, err
	}
	var n int64
	if n, g, err = berReadInt(g); err != nil {
		return m, err
	}
	m.MsgID = int32(n)
	if n, g, err = berReadInt(g); err != nil {
		return m, err
	}
	if n < 484 || n > 1<<31-1 {
		return m, errors.New("snmp: msgMaxSize out of range")
	}
	m.MaxSize = int32(n)
	fl, g, err := berExpect(g, berOctets)
	if err != nil || len(fl) != 1 {
		return m, errBER
	}
	m.Flags = fl[0]
	if m.Flags&flagPriv != 0 && m.Flags&flagAuth == 0 {
		return m, errors.New("snmp: privacy without authentication")
	}
	if n, _, err = berReadInt(g); err != nil {
		return m, err
	}
	m.SecModel = int(min(max(n, 0), 1<<20))
	sp, body, err := berExpect(body, berOctets)
	if err != nil {
		return m, err
	}
	if m.SecModel == usmSecurityModel {
		s, _, err := berExpect(sp, berSequence)
		if err != nil {
			return m, err
		}
		if m.Sec.EngineID, s, err = berExpect(s, berOctets); err != nil {
			return m, err
		}
		if n, s, err = berReadInt(s); err != nil {
			return m, err
		}
		m.Sec.Boots = int32(n)
		if n, s, err = berReadInt(s); err != nil {
			return m, err
		}
		m.Sec.Time = int32(n)
		if m.Sec.User, s, err = berExpect(s, berOctets); err != nil {
			return m, err
		}
		if m.Sec.AuthParams, s, err = berExpect(s, berOctets); err != nil {
			return m, err
		}
		m.authOff = offsetIn(raw, m.Sec.AuthParams)
		if m.Sec.PrivParams, _, err = berExpect(s, berOctets); err != nil {
			return m, err
		}
	}
	if m.Flags&flagPriv != 0 {
		m.Encrypted, _, err = berExpect(body, berOctets)
		return m, err
	}
	err = m.decodeScopedPDU(body)
	return m, err
}

// decodeScopedPDU reads a ScopedPDU into m.
func (m *snmpMessage) decodeScopedPDU(b []byte) (err error) {
	defer recoverInput("snmp scoped pdu", &err)
	s, _, err := berExpect(b, berSequence)
	if err != nil {
		return err
	}
	if m.ContextID, s, err = berExpect(s, berOctets); err != nil {
		return err
	}
	if m.ContextName, s, err = berExpect(s, berOctets); err != nil {
		return err
	}
	m.PDU, err = decodePDU(s)
	return err
}

// ---------------------------------------------------------------- BER encoding

func berAppendLen(b []byte, n int) []byte {
	switch {
	case n < 0x80:
		return append(b, byte(n))
	case n < 0x100:
		return append(b, 0x81, byte(n))
	case n < 0x10000:
		return append(b, 0x82, byte(n>>8), byte(n))
	default:
		return append(b, 0x84, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}

func berTLV(b []byte, tag byte, val []byte) []byte {
	return append(berAppendLen(append(b, tag), len(val)), val...)
}

func berIntBytes(n int64) []byte {
	var out []byte
	for {
		out = append([]byte{byte(n)}, out...)
		if n >= -128 && n < 128 {
			return out
		}
		n >>= 8
	}
}

func berUintBytes(n uint64) []byte {
	var out []byte
	for {
		out = append([]byte{byte(n)}, out...)
		n >>= 8
		if n == 0 {
			break
		}
	}
	if out[0]&0x80 != 0 {
		out = append([]byte{0}, out...)
	}
	return out
}

func berOIDBytes(o oid) []byte {
	if len(o) < 2 {
		o = append(o.add(), 0, 0)[:2]
	}
	var out []byte
	put := func(n uint64) {
		var tmp []byte
		tmp = append(tmp, byte(n&0x7f))
		for n >>= 7; n > 0; n >>= 7 {
			tmp = append([]byte{byte(n&0x7f | 0x80)}, tmp...)
		}
		out = append(out, tmp...)
	}
	put(uint64(o[0])*40 + uint64(o[1]))
	for _, n := range o[2:] {
		put(uint64(n))
	}
	return out
}

func berValue(b []byte, v snmpValue) []byte {
	switch v.Type {
	case berInteger:
		return berTLV(b, berInteger, berIntBytes(v.Int))
	case berOID:
		return berTLV(b, berOID, berOIDBytes(v.OID))
	case berCounter32, berGauge32, berTimeTicks, berCounter64:
		return berTLV(b, v.Type, berUintBytes(v.Uint))
	case berNull, berNoSuchObject, berNoSuchInstance, berEndOfMibView:
		return append(b, v.Type, 0)
	}
	return berTLV(b, v.Type, v.Bytes)
}

func encodePDU(p snmpPDU) []byte {
	var vbs []byte
	for _, vb := range p.VarBinds {
		x := berTLV(nil, berOID, berOIDBytes(vb.Name))
		x = berValue(x, vb.Value)
		vbs = berTLV(vbs, berSequence, x)
	}
	var body []byte
	body = berTLV(body, berInteger, berIntBytes(int64(p.RequestID)))
	body = berTLV(body, berInteger, berIntBytes(int64(p.ErrorStatus)))
	body = berTLV(body, berInteger, berIntBytes(int64(p.ErrorIndex)))
	body = berTLV(body, berSequence, vbs)
	return berTLV(nil, p.Type, body)
}

// encodeCommunity builds an SNMPv1 or v2c message.
func encodeCommunity(version int, community []byte, p snmpPDU) []byte {
	var body []byte
	body = berTLV(body, berInteger, berIntBytes(int64(version)))
	body = berTLV(body, berOctets, community)
	body = append(body, encodePDU(p)...)
	return berTLV(nil, berSequence, body)
}

func encodeScopedPDU(contextID, contextName []byte, p snmpPDU) []byte {
	var body []byte
	body = berTLV(body, berOctets, contextID)
	body = berTLV(body, berOctets, contextName)
	body = append(body, encodePDU(p)...)
	return berTLV(nil, berSequence, body)
}

// ---------------------------------------------------------------- USM

// usmAuthProto is an authentication protocol.
type usmAuthProto int

const (
	usmNoAuth usmAuthProto = iota
	usmMD5
	usmSHA
	usmSHA224 // RFC 7860
	usmSHA256
	usmSHA384
	usmSHA512
)

func usmAuthByName(s string) (usmAuthProto, bool) {
	switch s {
	case "md5":
		return usmMD5, true
	case "sha":
		return usmSHA, true
	case "sha-224":
		return usmSHA224, true
	case "sha-256":
		return usmSHA256, true
	case "sha-384":
		return usmSHA384, true
	case "sha-512":
		return usmSHA512, true
	}
	return usmNoAuth, false
}

func (a usmAuthProto) newHash() hash.Hash {
	switch a {
	case usmMD5:
		return md5.New()
	case usmSHA:
		return sha1.New()
	case usmSHA224:
		return sha256.New224()
	case usmSHA256:
		return sha256.New()
	case usmSHA384:
		return sha512.New384()
	case usmSHA512:
		return sha512.New()
	}
	return nil
}

// macLen is the length of the truncated HMAC in msgAuthenticationParameters.
func (a usmAuthProto) macLen() int {
	switch a {
	case usmMD5, usmSHA:
		return 12
	case usmSHA224: // RFC 7860 section 4.2.2: usmHMAC128SHA224AuthProtocol
		return 16
	case usmSHA256:
		return 24
	case usmSHA384:
		return 32
	case usmSHA512:
		return 48
	}
	return 0
}

func (a usmAuthProto) String() string {
	return [...]string{"none", "md5", "sha", "sha-224", "sha-256", "sha-384", "sha-512"}[a]
}

// usmPasswordToKey turns a password into a key (RFC 3414 A.2): the hash of a
// megabyte of the password repeated.
func usmPasswordToKey(a usmAuthProto, password string) []byte {
	h := a.newHash()
	if h == nil || password == "" {
		return nil
	}
	pw := []byte(password)
	buf := make([]byte, 64)
	idx := 0
	for count := 0; count < 1048576; count += 64 {
		for i := range buf {
			buf[i] = pw[idx%len(pw)]
			idx++
		}
		h.Write(buf)
	}
	return h.Sum(nil)
}

// usmLocalize binds a key to an engine (RFC 3414 A.2): hash(Ku | engineID | Ku).
func usmLocalize(a usmAuthProto, ku, engineID []byte) []byte {
	h := a.newHash()
	if h == nil {
		return nil
	}
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

// usmKeys are a user's keys localized to one engine.
type usmKeys struct {
	auth    usmAuthProto
	authKey []byte
	priv    bool   // AES-128
	privKey []byte // the first 16 bytes are the AES key
}

func newUSMKeys(auth usmAuthProto, authPass string, priv bool, privPass string, engineID []byte) *usmKeys {
	k := &usmKeys{auth: auth}
	if auth == usmNoAuth {
		return k
	}
	k.authKey = usmLocalize(auth, usmPasswordToKey(auth, authPass), engineID)
	if priv {
		k.priv = true
		// RFC 3826 section 1.2: the privacy key is localized with the authentication
		// protocol's hash; AES-128 uses its first 16 bytes
		k.privKey = usmLocalize(auth, usmPasswordToKey(auth, privPass), engineID)
	}
	return k
}

func (k *usmKeys) mac(msg []byte) []byte {
	m := hmac.New(k.auth.newHash, k.authKey)
	m.Write(msg)
	return m.Sum(nil)[:k.auth.macLen()]
}

// authenticate checks msg, whose authentication parameters are at off.
func (k *usmKeys) authenticate(msg []byte, off int) bool {
	n := k.auth.macLen()
	if n == 0 || off < 0 || off+n > len(msg) {
		return false
	}
	got := bytes.Clone(msg[off : off+n])
	tmp := bytes.Clone(msg)
	clear(tmp[off : off+n])
	return hmac.Equal(got, k.mac(tmp))
}

// aesCFB runs AES-128 in CFB-128 mode (RFC 3826 section 3.1.3). The IV is the
// engine's boots and time followed by the 64-bit salt.
func aesCFB(key []byte, boots, time int32, salt []byte, data []byte, decrypt bool) ([]byte, error) {
	if len(key) < 16 || len(salt) != 8 {
		return nil, errors.New("snmp: bad privacy parameters")
	}
	blk, err := aes.NewCipher(key[:16])
	if err != nil {
		return nil, err
	}
	iv := make([]byte, 16)
	iv[0], iv[1], iv[2], iv[3] = byte(boots>>24), byte(boots>>16), byte(boots>>8), byte(boots)
	iv[4], iv[5], iv[6], iv[7] = byte(time>>24), byte(time>>16), byte(time>>8), byte(time)
	copy(iv[8:], salt)
	out := make([]byte, len(data))
	ks := make([]byte, 16)
	for i := 0; i < len(data); i += 16 {
		blk.Encrypt(ks, iv)
		end := min(i+16, len(data))
		for j := i; j < end; j++ {
			out[j] = data[j] ^ ks[j-i]
		}
		// the next IV is the ciphertext block
		if decrypt {
			copy(iv, data[i:end])
		} else {
			copy(iv, out[i:end])
		}
	}
	return out, nil
}

// encodeV3 builds an SNMPv3 message. With keys and the auth flag set it is
// authenticated; with priv, the scoped PDU is encrypted with salt.
func encodeV3(m *snmpMessage, keys *usmKeys, salt []byte) ([]byte, error) {
	scoped := encodeScopedPDU(m.ContextID, m.ContextName, m.PDU)
	privParams := []byte{}
	var data []byte
	if m.Flags&flagPriv != 0 {
		if keys == nil || !keys.priv {
			return nil, errors.New("snmp: no privacy key")
		}
		enc, err := aesCFB(keys.privKey, m.Sec.Boots, m.Sec.Time, salt, scoped, false)
		if err != nil {
			return nil, err
		}
		privParams = salt
		data = berTLV(nil, berOctets, enc)
	} else {
		data = scoped
	}
	authLen := 0
	if m.Flags&flagAuth != 0 {
		if keys == nil || keys.auth == usmNoAuth {
			return nil, errors.New("snmp: no authentication key")
		}
		authLen = keys.auth.macLen()
	}
	// security parameters, remembering where the authentication parameters go
	var sp []byte
	sp = berTLV(sp, berOctets, m.Sec.EngineID)
	sp = berTLV(sp, berInteger, berIntBytes(int64(m.Sec.Boots)))
	sp = berTLV(sp, berInteger, berIntBytes(int64(m.Sec.Time)))
	sp = berTLV(sp, berOctets, m.Sec.User)
	sp = berTLV(sp, berOctets, make([]byte, authLen))
	authInSP := len(sp) - authLen
	sp = berTLV(sp, berOctets, privParams)
	spSeq := berTLV(nil, berSequence, sp)
	authInSP += len(spSeq) - len(sp)
	spOct := berTLV(nil, berOctets, spSeq)
	authInSP += len(spOct) - len(spSeq)

	var g []byte
	g = berTLV(g, berInteger, berIntBytes(int64(m.MsgID)))
	g = berTLV(g, berInteger, berIntBytes(int64(max(m.MaxSize, 484))))
	g = berTLV(g, berOctets, []byte{m.Flags})
	g = berTLV(g, berInteger, berIntBytes(usmSecurityModel))
	var body []byte
	body = berTLV(body, berInteger, berIntBytes(3))
	body = berTLV(body, berSequence, g)
	authInBody := len(body) + authInSP
	body = append(body, spOct...)
	body = append(body, data...)
	out := berTLV(nil, berSequence, body)
	if authLen > 0 {
		off := len(out) - len(body) + authInBody
		copy(out[off:], keys.mac(out))
	}
	return out, nil
}

// snmpMaxMsg is the largest message the agent sends or accepts.
const snmpMaxMsg = 8192
