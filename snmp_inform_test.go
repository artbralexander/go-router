package main

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// informReceiver answers informs on a local UDP port; it drops the first dropN.
func informReceiver(t *testing.T, v3 bool, dropN int32, engine []byte, auth usmAuthProto, authPass, privPass string) (int, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no UDP on 127.0.0.1:", err)
	}
	t.Cleanup(func() { pc.Close() })
	var got, acked atomic.Int32
	keys := newUSMKeys(auth, authPass, privPass != "", privPass, engine)
	go func() {
		b := make([]byte, 8192)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			m, err := decodeSNMP(b[:n])
			if err != nil {
				continue
			}
			if !v3 {
				if m.PDU.Type != pduInform {
					continue
				}
				if got.Add(1) <= dropN {
					continue
				}
				r := m.PDU
				r.Type = pduResponse
				pc.WriteTo(encodeCommunity(1, m.Community, r), from)
				acked.Add(1)
				continue
			}
			if len(m.Sec.EngineID) == 0 { // discovery
				rep := &snmpMessage{Version: 3, MsgID: m.MsgID, MaxSize: 1500, Sec: usmParams{EngineID: engine, Boots: 7, Time: 1234},
					ContextID: engine, PDU: snmpPDU{Type: pduReport, RequestID: m.PDU.RequestID,
						VarBinds: []varBind{{oidUSMStats.add(usmUnknownEngineIDs, 0), vCounter32(1)}}}}
				out, _ := encodeV3(rep, nil, nil)
				pc.WriteTo(out, from)
				continue
			}
			if !keys.authenticate(b[:n], m.authOff) {
				t.Errorf("inform does not authenticate with keys localized to the receiver")
				continue
			}
			plain, err := aesCFB(keys.privKey, m.Sec.Boots, m.Sec.Time, m.Sec.PrivParams, m.Encrypted, true)
			if err != nil || m.decodeScopedPDU(plain) != nil || m.PDU.Type != pduInform {
				t.Errorf("cannot decrypt the inform")
				continue
			}
			if got.Add(1) <= dropN {
				continue
			}
			r := m.PDU
			r.Type = pduResponse
			resp := &snmpMessage{Version: 3, MsgID: m.MsgID, MaxSize: 1500, Flags: m.Flags &^ flagReportable,
				Sec: usmParams{EngineID: engine, Boots: 7, Time: 1240, User: m.Sec.User}, ContextID: engine, PDU: r}
			out, _ := encodeV3(resp, keys, []byte{8, 7, 6, 5, 4, 3, 2, 1})
			pc.WriteTo(out, from)
			acked.Add(1)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port, &got, &acked
}

func TestSNMPInformsV2c(t *testing.T) {
	port, got, acked := informReceiver(t, false, 1, nil, 0, "", "")
	text := "router-id 1.1.1.1\nsnmp-server community public ro\nsnmp-server enable traps snmp linkdown\n" +
		"snmp-server inform retries 2 timeout 1\n" +
		"snmp-server host 127.0.0.1 informs version 2c infcomm udp-port " + itoa(port) + "\n"
	a := monAgent(t, text)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sendTraps(ctx)
	a.linkChanged("eth0", 2, true, false)
	deadline := time.Now().Add(6 * time.Second)
	for {
		if s := a.informStatus(); s != nil && s.Acked == 1 {
			if s.Sent != 1 || s.Retries != 1 || s.Failed != 0 || got.Load() != 2 || acked.Load() != 1 {
				t.Fatalf("%+v got %d", s, got.Load())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not acknowledged: %+v", a.informStatus())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := a.status(); !strings.Contains(strings.Join(st.Hosts, " "), "informs version 2c") || st.Informs == nil {
		t.Fatalf("%+v", st)
	}
}

func TestSNMPInformsV3(t *testing.T) {
	engine := []byte{0x80, 0, 0x1f, 0x88, 4, 't', 'r', 'a', 'p', 'd'}
	port, _, acked := informReceiver(t, true, 0, engine, usmSHA256, "infpass123", "infpriv123")
	text := "router-id 1.1.1.1\nsnmp-server group G v3 priv\nsnmp-server user inf G v3 auth sha-256 infpass123 priv aes 128 infpriv123\n" +
		"snmp-server enable traps snmp linkup\nsnmp-server inform timeout 1\n" +
		"snmp-server host 127.0.0.1 informs version 3 priv inf udp-port " + itoa(port) + "\n"
	a := monAgent(t, text)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sendTraps(ctx)
	a.linkChanged("eth0", 2, true, true)
	deadline := time.Now().Add(6 * time.Second)
	for acked.Load() == 0 || a.informStatus().Acked == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("not acknowledged: %+v %s", a.informStatus(), a.status().LastError)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// the receiver's engine is cached
	a.linkChanged("eth0", 2, true, true)
	for a.informStatus().Acked < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("second inform: %+v", a.informStatus())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// An inform nobody answers is sent 1 + retries times and counted as failed.
func TestSNMPInformsGiveUp(t *testing.T) {
	port, got, _ := informReceiver(t, false, 100, nil, 0, "", "")
	a := monAgent(t, "router-id 1.1.1.1\nsnmp-server community public ro\nsnmp-server enable traps snmp linkdown\nsnmp-server inform retries 1 timeout 1\n"+
		"snmp-server host 127.0.0.1 informs version 2c c udp-port "+itoa(port)+"\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.sendTraps(ctx)
	a.linkChanged("eth0", 2, true, false)
	deadline := time.Now().Add(6 * time.Second)
	for a.informStatus() == nil || a.informStatus().Failed == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%+v", a.informStatus())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got.Load() != 2 || !strings.Contains(a.status().LastError, "no response") {
		t.Fatalf("got %d, %s", got.Load(), a.status().LastError)
	}
}

func TestSNMPInformAndVRRPConfig(t *testing.T) {
	text := "router-id 1.1.1.1\nsnmp-server community public ro\nsnmp-server enable traps vrrp\nsnmp-server inform retries 5 timeout 30\n" +
		"snmp-server host 192.0.2.9 informs version 2c secretcomm\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range []string{"snmp-server enable traps vrrp", "snmp-server inform retries 5 timeout 30", "snmp-server host 192.0.2.9 informs version 2c secretcomm"} {
		if !strings.Contains(out, l+"\n") {
			t.Fatalf("%q missing:\n%s", l, out)
		}
	}
	if back, err := parseIOS(out); err != nil || renderIOS(back) != out {
		t.Fatalf("round trip: %v", err)
	}
	if strings.Contains(redactIOS(out), "secretcomm") {
		t.Fatal("inform community not redacted")
	}
	if _, err := parseIOS("router-id 1.1.1.1\nsnmp-server inform retries 101\n"); err == nil {
		t.Fatal("retries 101 accepted")
	}
}

func TestSNMPVRRPNewMaster(t *testing.T) {
	ifs, _ := net.Interfaces()
	if len(ifs) == 0 {
		t.Skip("no interfaces")
	}
	a := monAgent(t, "router-id 1.1.1.1\nsnmp-server community public ro\nsnmp-server enable traps vrrp\nsnmp-server host 192.0.2.9 traps version 2c c\n")
	a.vrrpChanged(VRRPStatus{Interface: ifs[0].Name, ID: 7, Family: "ipv4", State: "Backup"}, "Init")
	select {
	case <-a.traps:
		t.Fatal("trap for a backup")
	default:
	}
	a.vrrpChanged(VRRPStatus{Interface: ifs[0].Name, ID: 7, Family: "ipv4", State: "Master", Local: "192.0.2.2"}, "Backup")
	tr := <-a.traps
	idx := []uint32{uint32(ifs[0].Index), 7, 1}
	if tr.trapOID.cmp(oidVRRPv3NewMaster) != 0 || len(tr.vbs) != 2 ||
		tr.vbs[0].Name.cmp(oidVRRPv3OperationsEntry.add(3).add(idx...)) != 0 || netip.AddrFrom4([4]byte(tr.vbs[0].Value.Bytes)).String() != "192.0.2.2" ||
		tr.vbs[1].Value.Int != 3 {
		t.Fatalf("%+v", tr)
	}
	if vrrpNewMasterReason("Init", "") != 1 || vrrpNewMasterReason("Backup", "preempted a lower priority") != 2 {
		t.Fatal("reason")
	}
}
