package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"math/rand"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func testSupervisor(strict bool) *supervisor {
	s := newSupervisor(strict)
	s.minDelay, s.maxDelay = time.Millisecond, 4*time.Millisecond
	return s
}

func compByName(s *supervisor, name string) componentStatus {
	for _, c := range s.Status() {
		if c.Name == name {
			return c
		}
	}
	return componentStatus{}
}

func TestSupervisorRetriesFailedComponentAlone(t *testing.T) {
	s := testSupervisor(false)
	var runs, released atomic.Int32
	healthy := make(chan struct{})
	stopOther := s.start(context.Background(), "other", func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	})
	stop := s.start(context.Background(), "flaky", func(ctx context.Context) error {
		context.AfterFunc(ctx, func() { released.Add(1) })
		if runs.Add(1) < 4 {
			return errors.New("port busy")
		}
		close(healthy)
		<-ctx.Done()
		return nil
	})
	select {
	case <-healthy:
	case <-time.After(5 * time.Second):
		t.Fatal("component was not retried")
	}
	if c := compByName(s, "flaky"); c.State != compRunning || c.Restarts != 3 || c.LastError != "port busy" {
		t.Fatalf("status %+v", c)
	}
	if c := compByName(s, "other"); c.State != compRunning || c.Restarts != 0 {
		t.Fatalf("other component disturbed: %+v", c)
	}
	stop()
	stopOther()
	// every attempt had its own context, cancelled when the attempt ended
	for i := 0; released.Load() != 4 && i < 1000; i++ {
		time.Sleep(time.Millisecond)
	}
	if released.Load() != 4 {
		t.Fatalf("released %d attempt contexts, want 4", released.Load())
	}
	select {
	case err := <-s.fatal:
		t.Fatalf("unexpected fatal error %v", err)
	default:
	}
}

func TestSupervisorStrictStartIsFatal(t *testing.T) {
	s := testSupervisor(true)
	stop := s.start(context.Background(), "bgp", func(context.Context) error { return errors.New("bad listen") })
	defer stop()
	select {
	case err := <-s.fatal:
		if err.Error() != "bad listen" {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no fatal error while a new configuration starts")
	}
}

func TestSupervisorUnavailable(t *testing.T) {
	boom := errors.New("no such interface")
	if err := testSupervisor(true).unavailable("dhcp", boom); err != boom {
		t.Fatalf("strict: %v", err)
	}
	s := testSupervisor(false)
	if err := s.unavailable("dhcp", boom); err != nil {
		t.Fatal(err)
	}
	if d := s.degraded(); len(d) != 1 || d[0] != "dhcp" {
		t.Fatalf("degraded %v", d)
	}
}

func TestSupervisorStopWaits(t *testing.T) {
	s := testSupervisor(false)
	var done atomic.Bool
	stop := s.start(context.Background(), "slow", func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond)
		done.Store(true)
		return nil
	})
	stop()
	if !done.Load() {
		t.Fatal("stop returned while the component was still running")
	}
}

func TestRecoverInput(t *testing.T) {
	before := recoveredPanics.Load()
	parse := func(b []byte) (v byte, err error) {
		defer recoverInput("test", &err)
		return b[3], nil
	}
	if _, err := parse(nil); err == nil {
		t.Fatal("panic was not turned into an error")
	}
	if recoveredPanics.Load() != before+1 {
		t.Fatal("panic not counted")
	}
}

// wireParsers are the parsers of everything that arrives from outside, by name. A new
// parser goes in here, and a valid message for it in wireSeeds (wire_fuzz_test.go).
func wireParsers() map[string]func([]byte) {
	return map[string]func([]byte){
		"rip": func(b []byte) { parseRIP(b) }, "ripng": func(b []byte) { parseRIPng(b) },
		"eigrp": func(b []byte) { parseEIGRP(b, false) }, "eigrp6": func(b []byte) { parseEIGRP(b, true) },
		"lisp":                    lispFuzz, // lisp_test.go
		"wg-mesh nat":             mnFuzz,   // wgmesh_relay_test.go
		"mvpn":                    mvFuzz,   // mvpn_msg_test.go
		"babel":                   func(b []byte) { fuzzBabel(b) },
		"wg-mesh enrollment":      func(b []byte) { parseEnrollInfo(b) },
		"wg-mesh certificates":    wgCertFuzz, // wgmesh_join_test.go
		"gnmi":                    gnmiFuzz,   // gnmi_test.go
		"application recognition": nbarFuzz,   // nbar_test.go
		"intrusion detection":     utdFuzz,    // utd_test.go
		"vpc":                     vpcFuzz,    // mlag_run_test.go
		"netconf frames": func(b []byte) {
			for _, chunked := range []bool{false, true} {
				f := &ncFrames{r: bufio.NewReader(bytes.NewReader(b)), w: io.Discard, chunked: chunked}
				for range 100 {
					if _, err := f.read(4096); err != nil {
						break
					}
				}
			}
		},
		"netconf hello": func(b []byte) { parseNCHello(string(b)) },
		"netconf rpc": func(b []byte) {
			rpc, err := parseNCRPC(string(b), yangSchemaOf())
			if err != nil {
				ncErrors(err)
				return
			}
			tree := &yData{N: yangSchemaOf().root}
			_ = (&ncEditor{ops: rpc.ops}).apply(tree, rpc.config, "merge")
			if f := rpc.params.kid("filter"); f != nil {
				ncFilter(f.Kids, tree, yangSchemaOf().mods)
			}
		},
		"rsvp":                 func(b []byte) { _, _ = decodeRSVP(b) },
		"rsvp packet":          func(b []byte) { readRSVPPacket(b) },
		"ospf te":              func(b []byte) { _, _ = decodeOSPFTE(b) },
		"isis te":              func(b []byte) { decodeISISTE(b) },
		"l2tp":                 l2tpParse,                          // l2tp_msg_test.go
		"port mapping nat-pmp": pmFuzz, "port mapping pcp": pmFuzz, // portmap_test.go
		"port mapping soap": func(b []byte) { _, _, _ = parseSOAP(b) },
		"port mapping ssdp": func(b []byte) { parseSSDP(b) },
		"port mapping gena": func(b []byte) { parseCallback(string(b), ip("10.0.0.5")) },
		"hsrp":              func(b []byte) { decodeHSRP(b, false); decodeHSRP(b, true) },
		"hsrp packet": func(b []byte) {
			hsrpPayload(b, true, false)
			hsrpPayload(b, true, true)
			arpAnswer(b, nil, nil)
			ndAnswer(b, nil, nil)
		},
		"flex isis tlvs": flexISISFuzz, // flexalgo_test.go
		"sr isis tlvs": func(b []byte) { // sr_isis.go
			n := &isisSRNode{sids: map[netip.Prefix][]srPrefixSID{}, reach: map[netip.Prefix]reachInfo{}}
			s := &ISIS{cfg: &ISISConfig{}}
			s.cfg.MultiTopology = mtTransition
			for _, t := range parseTLVs(b) {
				if x, mt, ok := s.srTLV(t); ok {
					n.read(x, mt)
				}
			}
			srLabelOf(n.info.SRGB, 7)
			for _, m := range n.maps {
				m.find(m.Prefix)
			}
		},
		"sr ospf ri": func(b []byte) { decodeOSPFRI(b) }, "sr ospf prefix": func(b []byte) { decodeOSPFExtPrefix(b) },
		"sr ospf link": func(b []byte) { decodeOSPFExtLink(b) },
		"vrrp2":        func(b []byte) { decodeVRRP4v2(b, 7) },
		"pref64":       func(b []byte) { parsePREF64Options(b) }, // 464XLAT, DS-Lite
		"aftr name":    func(b []byte) { parseAFTRName(b) },
		"map-e rules":  func(b []byte) { parseS46Domains(o6S46ContMAPE, b) }, // MAP, 6rd
		"map-t rules":  func(b []byte) { parseS46Domains(o6S46ContMAPT, b) },
		"6rd option":   func(b []byte) { parse6RDOption(b) },
		"clat packet":  func(b []byte) { testCLAT(clatOwn, "", 1500).run(b) },
		"bfd":          func(b []byte) { parseBFD(b) }, "bgp open": func(b []byte) { decodeOpen(b) },
		"rtr": func(b []byte) { // rpki_rtr.go
			if p, err := readRTR(bytes.NewReader(b)); err == nil {
				s := rtrState{aspa: aspaTable{100: {5}}}
				s.changeASPA(p)
				s.change(p)
				parseRTRError(p)
			}
		},
		"bgp link state":       lsFuzzShow, // bgp_ls_test.go
		"link state databases": lsFuzzDBs,
		"bgp orf":              func(b []byte) { decodeORF(b, true); decodeORF(b, false); decodeORFCap(b) },
		"bgp aigp":             func(b []byte) { decodeAIGP(b) },
		"bgp prefix-sid": func(b []byte) { // srv6_bgp.go
			checkPrefixSID(b)
			a := &pathAttrs{PrefixSID: b}
			if s, ok := a.srv6L3(); ok {
				s.restore(0xfffff)
				s.transpose()
			}
			a.stripSRv6()
			luPrefixSID(b) // bgp_prefixsid.go
			a.labelIndex()
			a.originSRGB()
			a.setLabelIndex(1)
			srv6RouteSID(&bgpPath{Attrs: &pathAttrs{PrefixSID: b}, extra: mplsLabelField(5, true)}, false)
		},
		"isis srv6": func(b []byte) { // srv6_isis.go
			for _, t := range []uint8{tlvSRv6Locator, tlvRouterCap, tlvExtISReach} {
				(&isisSRv6Info{}).add([]tlv{{t, b}}, func(s sysID) string { return string(s[:]) })
			}
		},
		"ospf3 srv6": func(b []byte) { // srv6_ospf6.go
			decodeOSPF6Locators(b)
			ospf6LocatorText(b)
			decodeE6Link(append(make([]byte, 16), b...))
			decodeOSPFRI(b)
		},
		"srv6 route":         func(b []byte) { parseSRv6Route(b) },
		"bgp update":         func(b []byte) { decodeUpdateAP(b, true, nil) },
		"kernel route event": func(b []byte) { parseKernelEvent(rtmDelRoute, b) },
		"kernel link event":  func(b []byte) { parseKernelEvent(rtmNewLink, b) },
		"bgp update addpath": func(b []byte) { decodeUpdateAP(b, false, func(afiSafi) bool { return true }) },
		"dhcp":               func(b []byte) { parseDHCP(b) }, "lan guard frame": func(b []byte) { parseGuardFrame(b) }, "lan guard bindings": func(b []byte) { decodeGuardBindings(b, time.Now()) },
		"dns question": func(b []byte) { parseQuestion(b) },
		"dns message":  func(b []byte) { parseDNSMsg(b) }, "dns records": func(b []byte) { lastRecord(b) }, "igmp": func(b []byte) { parseIGMP(b) },
		"isis hello": func(b []byte) { parseHelloTLVs(b) }, "isis lsp": isisFuzzLSP, "isis restart": func(b []byte) { parseRestart(b) }, // isis_opts_test.go
		"evpn igmp": func(b []byte) { mcParseFrame(b) },
		"evpn nlri": func(b []byte) {
			x := map[nlri][]byte{}
			ns, _ := decodeEVPNNLRI(b, x)
			for _, n := range ns {
				if r, err := evpnFromKey(n.EVPN, x[n]); err == nil {
					_ = r.String()
				}
			}
		},
		"evpn arp": func(b []byte) { parseARP(b) }, "ldp": func(b []byte) { ldpParsePDU(b) }, "lldp": func(b []byte) { ParseLLDPDU(b) },
		"cdp": func(b []byte) { ParseCDP(b); ParseCDP(snapResum(b)) }, "udld": func(b []byte) { ParseUDLD(b); ParseUDLD(snapResum(b)) }, "snap frame": func(b []byte) { parseSNAP(b) },
		"ethernet oam": oamFuzz, // oam_msg_test.go
		"link oam":     linkOAMFuzz,
		"mdns":         func(b []byte) { parseMDNS(b) }, "ospf": func(b []byte) { parseOSPF(b) },
		"ospf grace lsa": func(b []byte) { parseGrace(b) }, "igp kernel route": func(b []byte) { parseIGPRoute(b, 188, afINET, rtTableMain) }, // igp_gr.go
		"ospf hello": func(b []byte) { decodeHello(b) }, "ospf lsa": func(b []byte) { parseLSA(b) },
		"ospf router lsa": func(b []byte) { decodeRouterLSA(b) }, "ospf network lsa": func(b []byte) { decodeNetworkLSA(b) },
		"ospf external lsa": func(b []byte) { decodeExternalLSA(b) }, "ospf summary": func(b []byte) { decodeSummaryLSA(b) },
		"ospf grace reason": func(b []byte) { graceReason(b) },
		"ospf3":             func(b []byte) { parseOSPF6(b) }, "ospf3 hello": func(b []byte) { decodeHello6(b) },
		"ospf3 lsa": func(b []byte) { parseLSA6(b) }, "ospf3 router": func(b []byte) { decodeRouter6LSA(b) },
		"ospf3 ipv4":     parseOSPF6v4,   // ospf6_af_test.go
		"ospf3 extended": parseExtended6, // sr_ospf6_test.go
		"ospf3 network":  func(b []byte) { decodeNetwork6LSA(b) }, "ospf3 link": func(b []byte) { decodeLink6LSA(b) },
		"ospf3 intra": func(b []byte) { decodeIntraPfx6LSA(b) }, "ospf3 inter": func(b []byte) { decodeInterPfx6LSA(b) },
		"ospf3 asbr": func(b []byte) { decodeInterRtr6LSA(b) }, "ospf3 external": func(b []byte) { decodeExt6(b) },
		"pim bootstrap": func(b []byte) { parseBSM(b) }, "pim candidate rp": func(b []byte) { parseCRPAdv(b) },
		"pim df election": func(b []byte) {
			if len(b) > 0 {
				parsePIMDF(b[0], b[1:])
			}
		},
		"pim assert": func(b []byte) { parsePIMAssert(b) }, "auto-rp": func(b []byte) { parseAutoRP(b) },
		"pim":  func(b []byte) { pimParse(b) },
		"msdp": func(b []byte) { parseMSDPSA(b) },
		"pim6": func(b []byte) { pimParse6(ip("fe80::1"), ip("ff02::d"), b) }, "mld": func(b []byte) { parseMLD(b) }, "mrt6 upcall": func(b []byte) { parseMRT6Msg(b) }, "pim hello": func(b []byte) { parsePIMHello(b) },
		"pim join": func(b []byte) { parsePIMJoinPrune(b) }, "pim register": func(b []byte) { parsePIMRegister(b) },
		"pim stop": func(b []byte) { parsePIMRegisterStop(b) }, "dhcp6": func(b []byte) { parseDH6(b) },
		"dhcp6 pd": func(b []byte) { parseIAPD(b) }, "bpdu": func(b []byte) { DecodeBPDU(b) },
		"mst bpdu": func(b []byte) { decodeMSTBPDU(b) }, "sstp": func(b []byte) { decodeSSTP(b) },
		"dhcp6 pd request": func(b []byte) { parseDH6PDReq(b) }, "dhcp6 pd grants": func(b []byte) { dh6PDGrants(b) }, // DHCP area
		"dhcp6 relay forward": func(b []byte) { parseDH6RelayChain(b, dh6RelayForw) },
		"dhcp6 relay reply":   func(b []byte) { parseDH6RelayChain(append([]byte{dh6RelayRepl}, b...), dh6RelayRepl) },
		"sr policy":           func(b []byte) { decodeSRPolicyAttr(b) },
		"sr policy routes":    func(b []byte) { decodeSRPolicyNLRI(famSRPol4, b); decodeSRPolicyNLRI(famSRPol6, b) },
		"tunnel encap":        func(b []byte) { decodeTunnelEncap(b) }, "wg cert": func(b []byte) { parseCert(b) },
		"wg endpoint": func(b []byte) { parseWGEndpoint(b) },
		"conntrack":   func(b []byte) { parseCTEntry(b) },
		"snmp":        func(b []byte) { decodeSNMP(b) },  // monitoring
		"radius":      func(b []byte) { parseRadius(b) }, // AAA area
		"ppp login": func(b []byte) {
			if p, err := parseRadius(b); err == nil {
				_, _ = parsePPPAsk(p, "s", "tok")
			}
		},
		"framed route": func(b []byte) { _, _ = parseFramedRoute(string(b), len(b)%2 == 1) },
		"eapol":        func(b []byte) { parseEAPOL(b) },
		"mka":          func(b []byte) { parseMKPDU(b) },
		"radius grant": func(b []byte) {
			if p, err := parseRadius(b); err == nil {
				dot1xReadAnswer(p)
				vpnReadGrant(p)
				pppReadGrant(p)
				subReadGrant(p)
				if g, err := dot1xParseGrant(p); err == nil {
					_, _ = dot1xACLProgs(&Config{}, g)
				}
			}
		},
		"tacacs+ authen reply": func(b []byte) { parseTacAuthenReply(b) }, "tacacs+ author": func(b []byte) { parseTacAuthorResponse(b) },
		"tacacs+ acct reply": func(b []byte) { parseTacAcctReply(b) }, "tacacs+ request": func(b []byte) { parseTacRequest(b, true) },
		"tacacs+ start": func(b []byte) { parseTacAuthenStart(b) }, "tacacs+ continue": func(b []byte) { parseTacAuthenContinue(b) },
		"snmp scoped": func(b []byte) { (&snmpMessage{}).decodeScopedPDU(b) },
		"flow export": func(b []byte) { (&flowCollector{}).decode(b) },
		"dnskey":      func(b []byte) { parseDNSKEY(b) }, "ds": func(b []byte) { parseDS(b) }, // DNSSEC
		"rrsig": func(b []byte) { parseRRSIG(b) }, "nsec": func(b []byte) { parseNSEC(b) }, "nsec3": func(b []byte) { parseNSEC3(b) },
		"conntrack sync": func(b []byte) { // HA: the body behind a valid MAC
			k := []byte("sync-key")
			decodeCTS(sealCTS(append(appendCTSHeader(nil, ctsHeader{Type: ctsUpdate}), b...), k), k)
		},
		"ikev2": func(b []byte) { // IPsec: a message, and what its payloads hold
			m, err := parseIKE(b)
			if err != nil {
				return
			}
			_, _ = parseIKENotifies(m.Payloads)
			_ = ikeDescribe(m.Payloads)
		},
		"ikev2 payloads": func(b []byte) { parseIKEPayloads(ikePSA, b) },
		"ikev2 sa":       func(b []byte) { parseIKESA(b) }, "ikev2 ke": func(b []byte) { parseIKEKE(b) },
		"ikev2 ts": func(b []byte) { parseIKETS(b) }, "ikev2 id": func(b []byte) {
			if id, err := parseIKEID(b); err == nil {
				_ = id.String()
			}
		},
		"ikev2 delete": func(b []byte) { parseIKEDelete(b) }, "ikev2 notify": func(b []byte) { parseIKENotify(b) },
		"eap":          func(b []byte) { parseEAP(b) },
		"xfrm acquire": func(b []byte) { parseXfrmAcquire(b) },
		"gikev2 policy": func(b []byte) {
			gkmFuzz(ikePayload{Type: ikePGSA, Body: b}, ikePayload{Type: ikePKD, Body: gkmSeed(ikePKD)})
		},
		"gikev2 keys": func(b []byte) {
			gkmFuzz(ikePayload{Type: ikePGSA, Body: gkmSeed(ikePGSA)}, ikePayload{Type: ikePKD, Body: b})
		},
		"gikev2 exceptions": func(b []byte) {
			p := testGKMPolicy()
			p.steps(ikeNotifies{{Type: ikeNBgprouterExceptions, Data: b}})
		},
		"ikev2 cfg":       func(b []byte) { parseIKECfg(b) },
		"radius mppe key": func(b []byte) { radiusMPPEKey(b, [16]byte{1}, []byte("secret")) },
		"eap client": func(b []byte) { // fragments of a server; TLS itself (slow) is in TestEAPClientRandom
			ca := &x509.CertPool{}
			c := &eapClient{conf: eapClientConf{User: "u", Password: "p", Methods: []byte{eapPEAP}, Now: time.Now, Roots: func() (*x509.CertPool, error) { return ca, nil }}}
			tun := c.newTunnel(eapPEAP)
			tun.run = func(io.ReadWriter) error { _, err := io.Copy(io.Discard, tun.conn); return err }
			c.method, c.answered, c.tun = eapPEAP, true, tun
			c.step(eapPacket{Code: eapRequest, ID: 9, Type: eapPEAP, Data: []byte{0}}.encode())
			c.step(b)
			c.step(append([]byte(nil), b...))
			c.close()
		},
		"eap client inside": func(b []byte) {
			m := &mschapPeer{user: "u", password: "p", rand: rand.New(rand.NewSource(1))}
			_, _ = m.step(b)
			_, _ = peapResult(b)
			peapRequest(b)
		},
		"eap mschapv2": func(b []byte) { // the answer of a client to the challenge
			m := newEAPLocal("vpn", func(string) (string, bool) { return "password", true })
			_, _ = m.step(context.Background(), eapPacket{Code: eapResponse, Type: eapIdentity, Data: []byte("user")}, nil)
			_, _ = m.step(context.Background(), eapPacket{Code: eapResponse, ID: 1, Type: eapMSCHAPv2, Data: b}, nil)
		},
		"kernel ipsec sa": func(b []byte) { parseXfrmSA(b) }, "kernel ipsec policy": func(b []byte) { parseXfrmPolicy(b) },
		"kernel gre policy": func(b []byte) { ownGREPolicy(b) }, "ocsp answer": wireOCSP, "crl": wireCRL, "nhrp nat extension": func(b []byte) { decodeCIEs(b) },
		"kernel ipsec route":  func(b []byte) { ipsecRouteVia(b) },
		"conntrack protoinfo": func(b []byte) { ctTCPInfo(b) },
		"acme answer":         acmeAnswers, // PKI
		"acme chain":          func(b []byte) { _, _ = acmeParseChain(b) },
		"ptp":                 ptpFuzz,
		"nft set elements":    func(b []byte) { parseNftKeys(b) },
		"cgnat state":         func(b []byte) { _, _ = decodeCGNState(b) },
		"address list":        addrListParseAny, // lists from URLs
		"dns blocklist":       blockParseAny,
		"upgrade package": func(b []byte) { // upgrade_sign.go: the manifest, and the checks on it
			if m, _ := readPackage(bytes.NewReader(b), nil); m.Version != "" {
				testTrust().check(m)
			}
		},
		"ip sla control":       func(b []byte) { parseSLAControl(b) },
		"ip sla responder":     slaRespParse,
		"twamp":                twampFuzz,
		"ip sla measurement":   func(b []byte) { parseSLAMeasure(b) },
		"icmp timestamp reply": func(b []byte) { parseICMPTimestamp(b) },
		"upgrade key":          func(b []byte) { _, _ = parseUpgradeKey(string(b)) },
		"tftp request":         func(b []byte) { parseTFTPRequest(b) },        // services
		"nhrp":                 func(b []byte) { decodeNHRP(nhrpFuzzFix(b)) }, // tunnels area: size and checksum made valid
	}
}

// No parser may need its guard: random and truncated input has to be refused by the
// parser's own checks. A failure here is a real bug that the guard would hide.
func TestParsersRejectRandomInput(t *testing.T) {
	for name, parse := range wireParsers() {
		rng := rand.New(rand.NewSource(1))
		before := recoveredPanics.Load()
		for i := 0; i < 20000 && recoveredPanics.Load() == before; i++ {
			b := make([]byte, rng.Intn(96))
			rng.Read(b)
			// small values exercise the length fields further than uniform bytes do
			if i%2 == 0 {
				for j := range b {
					b[j] %= 24
				}
			}
			parse(b)
		}
		if recoveredPanics.Load() != before {
			t.Errorf("%s: parser panicked on random input", name)
		}
	}
}
