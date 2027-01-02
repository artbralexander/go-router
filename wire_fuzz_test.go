package main

import (
	"math/rand"
	"net/netip"
	"os"
	"slices"
	"sort"
	"testing"
	"time"
)

// wireSeeds are valid messages for the parsers of wireParsers. Random bytes rarely get
// past the first length field; a valid message with a few bytes changed reaches the code
// behind it.
func wireSeeds(t testing.TB) map[string][][]byte {
	a := &pathAttrs{NextHop: ip("10.0.0.1"), AIGP: 1000, HasAIGP: true, OTC: 65001, HasOTC: true, DPath: []byte{1, 0, 0, 0, 1, 0, 1, 70}, ASPath: []asSegment{{Type: 2, ASNs: []uint32{65001, 65002}}}, HasLocalPref: true, LocalPref: 100, HasMED: true, MED: 5}
	v4, v6 := []netip.Prefix{pfx("10.1.0.0/16"), pfx("10.2.3.0/24")}, []nlri{prefixNLRI(pfx("2001:db8:1::/48")), prefixNLRI(pfx("2001:db8:2::/64"))}
	a6 := *a
	a6.NextHop = ip("2001:db8::1")
	upd := func(m []byte) []byte { return m[bgpHeaderLen:] }
	links := []routerLink{{ID: 0x0a000001, Data: 0x0a000002, Type: linkTransit, Metric: 10}, {ID: 0xc0a80100, Data: 0xffffff00, Type: linkStub, Metric: 1}}
	hello := encodeHello(&ospfHelloPkt{Mask: ip("255.255.255.0"), HelloInt: 10, Options: optE, Priority: 1, DeadInt: 40, DR: ip("10.0.0.1"), BDR: ip("10.0.0.2"), Neighbors: []uint32{1, 2}})
	dns := dnsQueryEDNS(7, "www.example.org", dnsTypeA, 1232, true)
	answer := append(dnsQuery(7, "www.example.org", dnsTypeA), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1, 0xc0, 16, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12)
	answer[7] = 2
	key := []byte("sync-key")
	cts := encodeCTS(ctsHeader{Type: ctsUpdate, Node: 1, Seq: 1}, []ctsEntry{ctsTestEntry4(), ctsTestEntry6()}, key)
	radius, err := (&radiusPacket{Code: radAccessRequest, ID: 7}).marshal()
	if err != nil {
		t.Fatal(err)
	}
	lldp := &LLDPDU{ChassisSub: 4, ChassisID: []byte{2, 0, 0, 0, 0, 9}, PortSub: 5, PortID: []byte("eth0"), TTL: 30, MED: &LLDPMED{Caps: 3, Class: 3, Policies: []MEDPolicy{{App: 1, Tagged: true, VLAN: 9}}}}
	pdu := (&dh6Msg{Type: dh6Solicit, XID: 7, Opts: []dh6Opt{{Code: 1, Data: []byte{0, 3, 0, 1, 2, 0, 0, 0, 0, 1}}, {Code: 25, Data: make([]byte, 12)}}}).encode()
	prefixes := []netip.Prefix{pfx("2001:db8:1::/64"), pfx("2001:db8:2::/48")}
	lsNLRIs, lsBodies := lsFuzzSeeds() // bgp_ls_test.go
	return map[string][][]byte{
		"mvpn":                    mvSeeds(),
		"wg-mesh nat":             mnSeeds(),
		"application recognition": nbarSeeds(t),
		"intrusion detection":     utdSeeds(),
		"netconf frames":          {[]byte("<a/>]]>]]><b/>]]>]]>"), []byte("\n#4\n<a/>\n#1\n \n##\n\n#4\n<b/>\n##\n")},
		"netconf hello":           {[]byte(`<hello xmlns="` + ncBase + `"><capabilities><capability>` + ncBase11 + `</capability></capabilities></hello>`)},
		"vpc":                     vpcSeeds(),
		"netconf rpc": {[]byte(ncTestRPC(`<get><filter type="subtree"><interfaces xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><interface><name>eth0</name><description/></interface></interfaces></filter></get>`)),
			[]byte(ncTestRPC(`<edit-config><target><running/></target><config xmlns:nc="` + ncBase + `">` + ncTestIface("eth0", `<description nc:operation="replace">x</description>`) + `</config></edit-config>`))},
		"bgp link state": lsNLRIs, "link state databases": lsBodies,
		"bgp open": {upd(encodeOpen(&bgpOpenMsg{ASN: 4200000001, HoldTime: 90, RouterID: ip("1.1.1.1"), Families: []afiSafi{famIPv4, famIPv6, famEVPN}, ExtNextHop: true, GRTime: 120, Roles: []uint8{3}}))},
		"bgp orf": {encodeORF(famIPv4, []orfEntry{{Seq: 5, Prefix: v4[0], LE: 24}, {Seq: 10, Deny: true, Prefix: v4[1]}})[1][bgpHeaderLen+4:],
			encodeORF(famIPv6, []orfEntry{{Seq: 5, Prefix: v6[0].Prefix, GE: 56, LE: 64}})[1][bgpHeaderLen+4:],
			appendORFCap(nil, map[afiSafi]uint8{famIPv4: 3, famIPv6: 1})[2:]},
		"bgp prefix-sid": {encodeSRv6L3(srv6Service{SID: ip("fc00:0:2::"), Behavior: sidEndDT46, Block: 32, Node: 16, Func: 16, TransLen: 16, TransOff: 48}), slices.Concat(encodeLabelIndex(1), encodeOriginatorSRGB(SRBlock{16000, 23999}, SRBlock{100, 199}))},
		"isis srv6": {append([]byte{0, 0}, isisLocatorEntry(srv6Loc{Prefix: pfx("fc00:0:1::/48")}, &srv6SID{SID: ip("fc00:0:1:1::"), Behavior: sidEnd, Block: 32, Node: 16, Func: 16})...), isisRouterCap(ip("10.255.0.1"), 0, isisSRv6Caps()...)[2:],
			appendISReach(nil, [7]byte{1}, 10, [][]byte{isisEndXSub(srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX}, nil), isisEndXSub(srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX}, &sysID{2})})[0]},
		"ospf3 srv6": {encodeOSPF6Locator(ospf6Locator{Prefix: pfx("fc00:0:1::/48"), Type: 1, Tag: 3}, &srv6SID{SID: ip("fc00:0:1:1::"), Behavior: sidEnd, Block: 32, Node: 16, Func: 16}),
			append(ospf6EndX(srv6SID{SID: ip("fc00:0:1:41::"), Behavior: sidEndX}, 0), ospf6EndX(srv6SID{SID: ip("fc00:0:1:42::"), Behavior: sidEndX}, 9)...),
			encodeOSPFRI(ospfSRInfo{Algos: []uint8{0}, SRv6: true, MSD: map[uint8]int{41: 10}})},
		"srv6 route": {seg6LocalMsg(rtmNewRoute, pfx("fc00:0:1:40::/128"), srv6Table, 7, srv6Action{Action: seg6ActEndDT4, VRFTable: 5})},
		"bgp aigp":   {{1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0}, {2, 0, 4, 9, 1, 0, 11, 0, 0, 0, 0, 0, 0, 1, 0}},
		"rtr": {rtrPDU(2, rtrCacheResponse, 1), rtrASPAPDU(true, 100, 1, 2), rtrASPAPDU(false, 100), rtrVRPPDU(2, true, pfx("192.0.2.0/24"), 1), rtrVRPPDU(1, true, pfx("2001:db8::/32"), 1),
			encodeRTRError(2, &rtrError{rtrCorrupt, "text", []byte{1, 2, 3}})},
		"bgp update": {upd(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: v4, Withdrawn: v4[:1]}, true)),
			upd(encodeMPUpdate(famIPv6, &a6, v6, nil, true, nil)), upd(encodeMPUpdate(famIPv6, nil, nil, v6, true, nil)), lsUpdate(a, lsNodeBytes(1), lsNodeBytes(2))},
		"bgp update addpath": {upd(encodeUpdate(&bgpUpdateMsg{Attrs: a, NLRI: v4, NLRIIDs: []uint32{1, 2}}, false)), upd(encodeMPUpdateAP(famIPv6, &a6, v6, []uint32{1, 2}, nil, nil, false, nil))},
		"flex isis tlvs":     {flexISISSeed()},
		"sr isis tlvs":       {srISISSeed()}, "sr ospf ri": {encodeOSPFRI(ospfSRInfo{Algos: []uint8{0}, SRGB: []SRBlock{{16000, 23999}}, SRLB: []SRBlock{{15000, 15999}}, Defs: []flexDef{{Algo: 128, Metric: 1, ExcludeAny: flexGroup{1}, PrefixMetric: true}}})},
		"sr ospf prefix": {encodeOSPFExtPrefix(ospfExtPrefix{RouteType: 1, Prefix: v4[0], SIDs: []srPrefixSID{{Index: 5}}, FAPM: []ospfFAPM{{Algo: 128, Metric: 7}}}), encodeOSPFExtPrefix(ospfExtPrefix{Prefix: v4[0], Range: 9, SIDs: []srPrefixSID{{Index: 5}}})},
		"sr ospf link":   {encodeOSPFExtLink(ospfExtLink{Type: 2, ID: 1, Data: 2, SIDs: []srAdjSID{{Label: 24001}, {Label: 24002, LAN: true, NbrRID: 3}}, Attr: flexAttr{Group: flexGroup{1, 2}, SRLG: []uint32{7}, TE: 5, HasTE: true, Delay: 9, HasDelay: true}})},
		"ospf3 extended": ext6Seeds(),
		"ospf":           {buildOSPF(ospfHello, 1, 0, hello)}, "ospf hello": {hello},
		"ospf lsa":          {buildLSA(lsaKey{lsaRouter, 1, 1, 0}, optE, initialSeq, encodeRouterLSA(2, links)).raw},
		"ospf router lsa":   {encodeRouterLSA(2, links)},
		"ospf external lsa": {encodeExternalLSA(0xffffff00, 20)}, "ospf summary": {encodeSummaryLSA(0xffffff00, 20)},
		"ospf3 router": {encodeRouter6LSA(1, 0x13, []router6Link{{Type: 2, Metric: 10}})}, "ospf3 network": {encodeNetwork6LSA(0x13, []uint32{1, 2})},
		"ospf3 link": {encodeLink6LSA(1, 0x13, ip("fe80::1"), prefixes)}, "ospf3 inter": {encodeInterPfx6LSA(10, prefixes[1])},
		"ospf3 external": {encodeExternal6LSA(prefixes[1], 20, true, ip("2001:db8::9"))}, "ospf3 asbr": {encodeInterRtr6LSA(0x13, 10, 5)},
		"wg-mesh enrollment": {enrollSeed(t)}, "wg-mesh certificates": wgCertSeeds(t),
		"rip": {encodeRIP(ripResponse, 2, []ripRTE{{Prefix: v4[0], Metric: 2, NextHop: ip("10.0.0.2")}, {Prefix: v4[1], Metric: 3}}, ripSign{Type: ripAuthMD5, KeyID: 1, Key: "k"}),
			encodeRIP(ripResponse, 1, []ripRTE{{Prefix: v4[0], Metric: 2}}, ripSign{}), encodeRIPWholeRequest(2, ripSign{Type: ripAuthText, Key: "k"})},
		"eigrp":    eigrpSeeds(false),
		"eigrp6":   eigrpSeeds(true),
		"ripng":    {encodeRIPng(ripResponse, []ripRTE{{Prefix: prefixes[0], Metric: 2}, {Prefix: prefixes[1], Metric: 3, NextHop: ip("fe80::2")}}), encodeRIPngWholeRequest()},
		"babel":    babelSeedPackets(),
		"isis lsp": isisFuzzSeeds(), "isis restart": {{1, 0, 30}, {2, 0, 30, 0, 0, 0, 0, 0, 2}},
		"hsrp":        {hsrpTestMsg(false).encode(hsrpSigner{text: "cisco"}), hsrpTestMsg(true).encode(hsrpSigner{md5: true, key: "k"}), hsrpTestMsg(true).encode(hsrpSigner{text: "cisco"})},
		"hsrp packet": {hsrpPacket(ip("192.0.2.1"), true, hsrpTestMsg(true).encode(hsrpSigner{})), hsrpPacket(ip("fe80::1"), true, hsrpTestMsg(true).encode(hsrpSigner{}))},
		"pref64":      {appendPREF64(append([]byte{134}, make([]byte, 15)...), pfx("64:ff9b::/96"), time.Hour)},
		"aftr name":   {aftrOption("aftr.example.net")},
		"clat packet": {udp4(clatHost, clatLong, 1500), tcp6(clatSrv6, clatHost6, 2, []byte{2, 4, 5, 0xb4}, 9), mk6(clatSrv6, clatHost6, 58, 64, 0, l4(58, clatSrv6, clatHost6, icmpMsg(1, 4, 0, udp6(clatHost6, clatSrv6, 20))))},
		"vrrp2":       {advert4v2(ip("192.0.2.2"), 7, 100, time.Second, []netip.Addr{ip("192.0.2.254")})},
		"dns message": {dns, answer}, "dns records": {answer}, "dns question": {dns}, "mdns": {answer},
		"dhcp":  {(&dhcpPacket{Op: 1, XID: 1, CHAddr: mustMAC("02:00:00:00:00:01")}).encode()},
		"dhcp6": {pdu}, "dhcp6 pd request": {pdu},
		"cdp":          {(&CDPMsg{Version: 2, TTL: 180, DeviceID: "sw", PortID: "eth1", Addrs: []netip.Addr{ip("192.0.2.1"), ip("2001:db8::1")}, Caps: 9, HasNative: true, NativeVLAN: 1, Duplex: "full", HasVoice: true, VoiceVLAN: 9, VoiceQuery: true}).Encode()},
		"udld":         {(&UDLDMsg{Op: udldProbe, ID: UDLDID{"A", "eth1"}, HasEcho: true, Echo: []UDLDID{{"B", "eth1"}, {"C", "eth2"}}, Interval: 7, Timeout: 5, Name: "a", Seq: 1}).Encode()},
		"snap frame":   {encodeSNAP([]byte{2, 0, 0, 0, 0, 1}, snapCDP, make([]byte, 50))},
		"ethernet oam": oamSeeds(),
		"link oam":     linkOAMSeeds(),
		"evpn nlri":    mcRouteSeeds(),
		"evpn igmp":    mcFrameSeeds(),
		"evpn arp":     {hostARP(1, "02:00:00:00:00:01", "10.0.0.5", "10.0.0.1"), ndFrame(136, "02:00:00:00:00:01", "fe80::1", "2001:db8::5", 2, 1, 2, 0, 0, 0, 0, 2)},
		"lldp":         {lldp.Encode()}, "bpdu": {EncodeBPDU(&BPDU{Type: bpduRST, Version: 2})},
		"mst bpdu": {encodeMSTBPDU(testMSTBPDU())}, "sstp": {encodeSSTP([6]byte{2, 0, 0, 0, 0, 1}, 10, 10, EncodeBPDU(&BPDU{Type: bpduRST, Version: 2}))},
		"igmp":             {encodeIGMPQuery(ip("239.1.1.1"), 100, true, 2, 125, []netip.Addr{ip("10.0.0.1")}), encodeIGMPReportV2(ip("239.1.1.1"))},
		"pim":              {(&pimHelloMsg{Holdtime: 30}).encode()},
		"pim6":             {pimSeal6(ip("fe80::1"), ip("ff02::d"), (&pimHelloMsg{Holdtime: 30}).encode())},
		"msdp":             {encodeMSDPSA(ip("10.0.0.1"), []sgKey{{ip("10.0.0.2"), ip("239.1.1.1")}})[3:]},
		"mld":              {encodeMLDQuery(ip("ff1e::1"), time.Second, true, 2, 125, []netip.Addr{ip("2001:db8::1")}), encodeMLDReport(icmp6MLDReport, ip("ff1e::1")), encodeMLDReportV2([]igmpRecord{{Type: 1, Group: ip("ff1e::1"), Sources: []netip.Addr{ip("2001:db8::1")}}})},
		"pim bootstrap":    {pimSeedBSM().encode(false)[4:]},
		"pim df election":  {append([]byte{pimDFMsgBack << 4}, (&pimDFMsg{Sub: pimDFMsgBack, RP: ip("10.0.0.1"), Target: ip("10.0.0.2")}).encode()[4:]...)},
		"pim candidate rp": {(&crpAdv{Holdtime: 150, RP: ip("10.0.0.1"), Groups: []bsrRange{{netip.MustParsePrefix("239.0.0.0/8"), true}}}).encode()[4:]},
		"pim assert":       {(&pimAssertMsg{Group: ip("239.1.1.1"), Source: ip("10.0.0.1"), Pref: 110, Metric: 20}).encode()[4:]},
		"auto-rp":          {(&autoRPMsg{Holdtime: 181, RPs: []autoRPEntry{{ip("10.0.0.1"), []autoRPGroup{{netip.MustParsePrefix("239.0.0.0/8"), true, true}}}}}).encode()},
		"bfd":              {(&bfdPacket{Version: 1, State: bfdUp, DetectMult: 3, MyDisc: 5, YourDisc: 99, DesiredMinTx: 1000, RequiredMinRx: 1000}).encode()},
		"ldp":              {ldpPDU(ldpID{LSR: ip("10.0.0.1")}, ldpHello{HoldTime: 15, Transport: ip("10.0.0.1")}.msg(1))},
		"snmp":             {encodeCommunity(1, []byte("notpublic"), snmpPDU{Type: 0xa0, RequestID: 1})},
		"radius":           {radius},
		"eapol":            {eapolFrame{2, eapolEAP, eapPacket{eapResponse, 1, eapIdentity, []byte("user")}.encode()}.marshal()},
		"mka":              {mkaSeedPDU()},
		"radius grant":     {dot1xSeedAccept(), vpnSeedAccept(), pppSeedAccept()},
		"ppp login":        {pppSeedAsk()}, "framed route": {[]byte("10.1.0.0/16 0.0.0.0 1"), []byte("2001:db8::/32 ::1 2")},
		"tacacs+ authen reply": {encodeTacAuthenReply(tacAuthenReply{Status: tacAuthenGetPass, Msg: "Password: "})},
		"tacacs+ author":       {encodeTacAuthorResponse(tacAuthorResponse{Status: tacAuthorPassAdd, Args: []string{"priv-lvl=15"}})},
		"conntrack sync":       {cts[:len(cts)-ctsMACLen][len(appendCTSHeader(nil, ctsHeader{Type: ctsUpdate})):]},
		"ikev2": {encodeIKEClear(ikeHeader{SPIi: ikeSPI{1}, Exchange: ikeSAInit, Flags: ikeFlagInitiator}, []ikePayload{
			{Type: ikePSA, Body: ikeSeedSA()}, {Type: ikePKE, Body: encodeIKEKE(groupX25519, make([]byte, 32))}, {Type: ikePNonce, Body: make([]byte, 32)},
			ikeNotify{Type: ikeNNATSource, Data: make([]byte, 20)}.payload()})},
		"ikev2 sa":             {ikeSeedSA()},
		"ikev2 ts":             {encodeIKETS(anyTS(true, true))},
		"ikev2 id":             {ikeID{ikeIDFQDN, "a.example.com"}.body(), ikeAddrID(ip("192.0.2.1")).body()},
		"nhrp":                 {nhrpFuzzFix(mustHex("000108000000000000ff0040000000000100010004040000000000010000001cc0000201ac100001ac100002"))},
		"nft set elements":     {nftKeysSeed()},
		"cgnat state":          {[]byte(`{"subscribers":[{"pool":"P","inside":"10.0.0.1","address":"198.51.100.1","blocks":[{"global":"198.51.100.1","first":1024,"size":64,"since":"2026-01-02T03:04:05Z"}]}]}`)},
		"address list":         {[]byte("192.0.2.0/24 # x\n198.51.100.1 - 198.51.100.9\n"), []byte("192.0.2.1,192.0.2.9,DE\n"), []byte(`{"a":[{"b":"192.0.2.1"}]}`)},
		"dns blocklist":        {[]byte("0.0.0.0 ads.example\n||ads.example^\n@@||a.example^\n"), []byte("ads.example\n*.b.example\n")},
		"sr policy":            {encodeSRPolicyAttr(srpTestPolicy()), encodeSRPolicyAttr(srpTestPolicy6())},
		"sr policy routes":     {appendSRPolicyNLRI(nil, srPolicyNLRI(1, srteKey{10, ip("192.0.2.5")})), appendSRPolicyNLRI(nil, srPolicyNLRI(1, srteKey{10, ip("2001:db8::5")}))},
		"tunnel encap":         {mustAttr(t, testSite())},
		"upgrade package":      {signedPackage(t, "2.0", 5, nil, 1)},
		"upgrade key":          {[]byte(testPubPEM(1)), []byte(upgradeKeyText(testPub(1)))},
		"acme answer":          acmeFuzzSeeds(t),
		"acme chain":           {pemOf([]byte{0x30, 3, 2, 1, 0})},
		"ip sla control":       {slaTestRequest().pack()},
		"ip sla responder":     {slaTestRequest().pack(), packSLAMeasure(slaMeasure{Sent: 1, Seq: 1}, 124)},
		"twamp":                twampSeeds(),
		"ptp":                  ptpSeeds(),
		"ip sla measurement":   {packSLAMeasure(slaMeasure{Sent: 1, Seq: 1}, 124)},
		"icmp timestamp reply": {append([]byte{14, 0}, icmpTimestamp(1, 2, 3)[2:]...)},
		"eap":                  {eapPacket{Code: eapResponse, ID: 1, Type: eapIdentity, Data: []byte("user")}.encode()},
		"ikev2 cfg":            {{ikeCfgRequest, 0, 0, 0, 0, ikeCfgIP4, 0, 0, 0, ikeCfgIP4DNS, 0, 4, 10, 0, 0, 1}},
		"lisp":                 lispSeeds(),
		"gnmi":                 gnmiSeeds(),
		"rsvp":                 rsvpSeeds(), "rsvp packet": {ipPacketSeed()}, "ospf te": {encodeOSPFTE(ospfTELSA{Router: ip("192.0.2.1")}), encodeOSPFTE(ospfTELSA{IsLink: true, Type: 1, ID: 7, teAttrs: teSeed()})}, "isis te": encodeISISTE(teSeed()),
		"l2tp": {l2tpSeedMsg().encodeSigned([]L2TPDigest{{Secret: "x"}}, nil), l2tpHiddenSeed(), (&l2tpMsg{Ver: 2, ID: 1}).addU16(avpMessageType, true, l2tpHello).encode(),
			l2tp2Msg(l2tpSCCRQ).add(avpHostName, true, []byte("lac")).addU16(avpAssignedTunnel, true, 7).addU16(avpRecvWindow, true, 4).add(avpChallenge, true, l2tpRandom(16)).encode()},
		"port mapping nat-pmp": {mustHex("00020000005013880000003c"), {0, 0}},
		"port mapping pcp":     {append(pcpMapReq("10.0.0.5", "aaaaaaaaaaaa", 6, 80, 5000, 600), pcpOptPreferFailure, 0, 0, 0)},
		"port mapping soap":    {soapReq(igdIPConn, "AddPortMapping", "NewExternalPort", "5000", "NewProtocol", "TCP")},
		"port mapping ssdp":    {[]byte("M-SEARCH * HTTP/1.1\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n")},
		"port mapping gena":    {[]byte("<http://10.0.0.5:1234/ev?x=1>")},
		"xfrm acquire":         {cmapSeedAcquire()},
		"gikev2 policy":        {gkmSeed(ikePGSA)}, "gikev2 keys": {gkmSeed(ikePKD)},
		"gikev2 exceptions": {encodeGKMSteps([]gkmStep{{gkmTestSSH, -1}, {gkmTestNets, 0}})},
		"radius mppe key":   {append([]byte{0x80, 1}, make([]byte, 48)...)},
		"map-e rules":       {appendDH6Opts(nil, []dh6Opt{{o6S46ContMAPE, s46MAPE("2001:db8:ffff::1", s46Rule(mapRule{V6: netip.MustParsePrefix("2001:db8::/40"), V4: netip.MustParsePrefix("192.0.2.0/24"), EA: 16, Offset: 6}, true))}})},
		"map-t rules":       {appendDH6Opts(nil, []dh6Opt{{o6S46ContMAPT, s46MAPT("2001:db8:ff::/64", s46Rule(mapRule{V6: netip.MustParsePrefix("2001:db8::/40"), V4: netip.MustParsePrefix("192.0.2.0/24"), EA: 16, Offset: 6}, true))}})},
		"6rd option":        {opt212(8, 32, "2001:db8::", "10.0.0.1")},
		"eap client": {eapPacket{Code: eapRequest, ID: 1, Type: eapPEAP, Data: []byte{0, 22, 3, 3, 0, 1, 0}}.encode(),
			eapPacket{Code: eapRequest, ID: 2, Type: eapPEAP, Data: []byte{eapTLSLength | eapTLSMore, 0, 0, 1, 0, 22, 3, 3}}.encode()},
		"eap client inside": {append([]byte{mschapChallenge, 1, 0, 21, 16}, make([]byte, 16)...), {0x80, 3, 0, 2, 0, 1}, []byte("\x04\x01\x00\x20E=691 R=1 C=00 V=3 M=no")},
		"eap mschapv2":      {append(append([]byte{mschapResponse, 1, 0, 58, 49}, make([]byte, 49)...), "user"...)},
	}
}

func ikeSeedSA() []byte { return encodeIKESA(ikeOffer(ikeDefaultProposals, ikeProtoIKE, nil, nil)) }

// mutate changes a message the way the interesting ones differ: single bytes, lengths
// that are too large or zero, a piece missing or doubled.
func mutate(rng *rand.Rand, b []byte) []byte {
	b = slices.Clone(b)
	for n := 1 + rng.Intn(3); n > 0 && len(b) > 0; n-- {
		i := rng.Intn(len(b))
		switch rng.Intn(7) {
		case 0:
			b[i] ^= 1 << rng.Intn(8)
		case 1:
			b[i] = []byte{0, 1, 0x7f, 0x80, 0xff}[rng.Intn(5)]
		case 2:
			b[i] += byte(rng.Intn(5)) - 2
		case 3:
			b = b[:i]
		case 4:
			b = slices.Delete(b, i, min(i+1+rng.Intn(4), len(b)))
		case 5:
			b = slices.Insert(b, i, b[i:min(i+1+rng.Intn(16), len(b))]...)
		case 6:
			b = slices.Insert(b, i, byte(rng.Intn(256)))
		}
	}
	return b
}

// tryParser reports what is wrong with how a parser takes an input: a panic, also one
// that recoverInput turned into an error, or taking far too long over a small message.
func tryParser(parse func([]byte), b []byte) (bad string) {
	before := recoveredPanics.Load()
	defer func() {
		if recover() != nil || recoveredPanics.Load() != before {
			bad = "panicked"
		}
	}()
	// slow every time, or the machine only gave this process no CPU for a while
	for range 3 {
		start := time.Now()
		parse(slices.Clone(b))
		d := time.Since(start)
		if d <= 5*time.Second {
			return ""
		}
		bad = "took " + d.String()
	}
	return
}

// TestParsersRejectMutatedMessages: LAB_SEED picks the mutations, LAB_ITER how many of
// each message (default 10000).
func TestParsersRejectMutatedMessages(t *testing.T) {
	seeds, parsers := wireSeeds(t), wireParsers()
	names := make([]string, 0, len(seeds))
	for n := range seeds {
		names = append(names, n)
	}
	sort.Strings(names)
	seed, iter := int64(envInt("LAB_SEED", 1)), envInt("LAB_ITER", 10000)
	for _, name := range names {
		parse := parsers[name]
		if parse == nil {
			t.Errorf("wireSeeds has a message for %q, which is no parser", name)
			continue
		}
		rng := rand.New(rand.NewSource(seed))
	next:
		for _, valid := range seeds[name] {
			for i := 0; i < iter; i++ {
				b := valid
				if i > 0 {
					b = mutate(rng, valid)
				}
				if bad := tryParser(parse, b); bad != "" {
					t.Errorf("%s %s on %x", name, bad, b)
					break next
				}
			}
		}
	}
}

// FuzzWire is native fuzzing of one parser, picked by LAB_FUZZ:
//
//	LAB_FUZZ="bgp update" go test -run '^$' -fuzz '^FuzzWire$' -fuzztime 5m .
//
// Without LAB_FUZZ the first byte of the input picks the parser. An input that fails is
// kept in testdata/fuzz/FuzzWire and is from then on part of the normal suite.
func FuzzWire(f *testing.F) {
	parsers, seeds := wireParsers(), wireSeeds(f)
	names := make([]string, 0, len(parsers))
	for n := range parsers {
		names = append(names, n)
	}
	sort.Strings(names)
	only := os.Getenv("LAB_FUZZ")
	if only != "" && parsers[only] == nil {
		f.Fatalf("no parser %q; there are %q", only, names)
	}
	for i, n := range names {
		for _, b := range seeds[n] {
			if only == "" || only == n {
				f.Add(byte(i), b)
			}
		}
	}
	f.Fuzz(func(t *testing.T, pick byte, b []byte) {
		n := only
		if n == "" {
			n = names[int(pick)%len(names)]
		}
		if bad := tryParser(parsers[n], b); bad != "" {
			t.Fatalf("%s %s on %x", n, bad, b)
		}
	})
}

// The checks above are worth something only if a broken parser is noticed, also behind
// the guard that turns a panic into an error.
func TestTryParserNotices(t *testing.T) {
	short := func(b []byte) { _ = b[4] }
	guarded := func(b []byte) {
		var err error
		defer recoverInput("test", &err)
		short(b)
	}
	for name, parse := range map[string]func([]byte){"bare": short, "guarded": guarded} {
		if tryParser(parse, []byte{1, 2}) == "" || tryParser(parse, make([]byte, 5)) != "" {
			t.Errorf("%s: a panic is not told from a good run", name)
		}
	}
}

func eigrpSeeds(v6 bool) (out [][]byte) {
	for _, r := range eigrpRouteSamples(v6) {
		for _, wide := range []bool{false, true} {
			out = append(out, encodeEIGRP(eigrpUpdate, 0, 5, 6, 100, encodeERoute(r, wide), eigrpSign{Type: eigrpAuthSHA, Key: "k", Src: netip.MustParseAddr("192.0.2.1")}))
		}
	}
	return append(out, encodeEIGRP(eigrpHello, 0, 0, 0, 100, eigrpParamTLV([6]uint8{1, 0, 1}, 15), eigrpSign{Type: eigrpAuthMD5, KeyID: 1, Key: "k"}))
}
