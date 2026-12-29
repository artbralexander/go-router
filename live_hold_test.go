package main

import (
	"testing"
	"time"
)

func TestLiveHoldGateway(t *testing.T) {
	defer setLiveKept(nil, nil)
	liveHoldGateway(liveGateway{Key: "vrrp eth1/5/ipv4", Dev: "vr4.3.5", FD: -1})
	liveHoldGateway(liveGateway{Key: "vrrp eth2/6/ipv4", Dev: "eth2", FD: -1})
	liveDropGateway("vrrp eth2/6/ipv4") // became backup before the upgrade
	gs, _ := liveHeld()
	liveDropGateway("vrrp eth1/5/ipv4")
	if len(gs) != 1 || gs[0].Dev != "vr4.3.5" {
		t.Fatalf("handed over: %+v", gs)
	}
	setLiveKept(gs, nil)
	if !liveGatewayDevice("vr4.3.5") || liveGatewayDevice("eth2") {
		t.Error("the device of a held group must stay, and no other")
	}
	if takeLiveGateway("vrrp eth2/6/ipv4") || !takeLiveGateway("vrrp eth1/5/ipv4") {
		t.Error("only the master goes on as master")
	}
	if takeLiveGateway("vrrp eth1/5/ipv4") || liveGatewayDevice("vr4.3.5") {
		t.Error("only once: a group that starts again takes part in the election")
	}
	setLiveKept(gs, nil)
	liveKept.until = time.Now().Add(-time.Second)
	if takeLiveGateway("vrrp eth1/5/ipv4") {
		t.Error("too late: somebody else has been elected")
	}
}

func TestLiveHoldPPP(t *testing.T) {
	defer setLiveKept(nil, nil)
	liveHoldPPP(livePPP{Name: "eth0 client wan", PID: 7})
	liveHoldPPP(livePPP{Name: "eth1 client gone", PID: 8})
	liveDropPPP("eth1 client gone")
	_, ps := liveHeld()
	liveDropPPP("eth0 client wan")
	setLiveKept(nil, ps)
	if _, ok := takeLivePPP("eth1 client gone"); ok {
		t.Error("a program that ended was handed over")
	}
	if p, ok := takeLivePPP("eth0 client wan"); !ok || p.PID != 7 {
		t.Errorf("%+v %v", p, ok)
	}
	if _, ok := takeLivePPP("eth0 client wan"); ok {
		t.Error("taken twice")
	}
}
