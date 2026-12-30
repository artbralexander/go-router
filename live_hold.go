package main

// ============================================================================
// More that a live upgrade (live_upgrade.go) hands over: the virtual addresses that
// this router holds as VRRP master or active HSRP router, and the PPPoE programs that
// run as its children.
//
// A new process would take part in an election as backup first, and the hosts would be
// without a gateway until the timer runs out; and a second pppd could not dial while the
// first one has the session.
// ============================================================================

import (
	"slices"
	"sync"
	"time"
)

// liveGateway is a group whose addresses this router holds.
type liveGateway struct {
	Key string `json:"key"`
	Dev string `json:"dev"` // the macvlan, or the interface itself
	// FD is the packet socket that makes the network card accept the virtual MAC; it stays
	// open until the new process has one. -1 without.
	FD int `json:"fd"`
}

// livePPP is a pppd or pppoe-server that goes on.
type livePPP struct {
	Name    string `json:"name"` // interface and role
	PID     int    `json:"pid"`
	Spec    string `json:"spec"`     // hash of its command and files: another one cannot be taken over
	Dir     string `json:"dir"`      // its files
	SessDir string `json:"sess_dir"` // where its scripts record sessions
}

// liveGatewayWait: a group that starts later than this after a takeover has lost its
// place, because the others have elected somebody.
const liveGatewayWait = 20 * time.Second

var liveKept struct {
	sync.Mutex
	held     map[string]liveGateway // by this process
	gateways []liveGateway          // taken over, not used yet
	until    time.Time
	ppp      map[string]livePPP // by this process
	pppFrom  []livePPP          // taken over, not used yet
}

// setLiveKept is called by the new process.
func setLiveKept(gs []liveGateway, ps []livePPP) {
	liveKept.Lock()
	liveKept.gateways, liveKept.pppFrom, liveKept.until = gs, ps, time.Now().Add(liveGatewayWait)
	liveKept.Unlock()
	for _, g := range gs {
		if g.FD > 2 {
			liveCloseOnExec(g.FD) // not for programs that the router starts
		}
	}
	if slices.ContainsFunc(gs, func(g liveGateway) bool { return g.FD > 2 }) {
		time.AfterFunc(liveGatewayWait, func() {
			for _, g := range gs {
				if g.FD > 2 {
					liveCloseFD(g.FD)
				}
			}
		})
	}
}

// liveHeld is what the old process hands over.
func liveHeld() (gs []liveGateway, ps []livePPP) {
	liveKept.Lock()
	defer liveKept.Unlock()
	for _, k := range sortedKeys(liveKept.held) {
		gs = append(gs, liveKept.held[k])
	}
	for _, k := range sortedKeys(liveKept.ppp) {
		ps = append(ps, liveKept.ppp[k])
	}
	return gs, ps
}

func liveHoldGateway(g liveGateway) {
	liveKept.Lock()
	defer liveKept.Unlock()
	if liveKept.held == nil {
		liveKept.held = map[string]liveGateway{}
	}
	liveKept.held[g.Key] = g
}

func liveDropGateway(key string) {
	liveKept.Lock()
	defer liveKept.Unlock()
	delete(liveKept.held, key)
}

// takeLiveGateway tells whether the previous process held this group's addresses. It says
// so once: a group that starts again later takes part in the election as always.
func takeLiveGateway(key string) bool {
	liveKept.Lock()
	defer liveKept.Unlock()
	i := slices.IndexFunc(liveKept.gateways, func(g liveGateway) bool { return g.Key == key })
	if i < 0 {
		return false
	}
	liveKept.gateways = slices.Concat(liveKept.gateways[:i], liveKept.gateways[i+1:])
	return time.Now().Before(liveKept.until)
}

// liveGatewayDevice tells whether a device waits for its group, so that nobody removes it
// as left behind.
func liveGatewayDevice(dev string) bool {
	liveKept.Lock()
	defer liveKept.Unlock()
	return time.Now().Before(liveKept.until) && slices.ContainsFunc(liveKept.gateways, func(g liveGateway) bool { return g.Dev == dev })
}

func liveHoldPPP(p livePPP) {
	liveKept.Lock()
	defer liveKept.Unlock()
	if liveKept.ppp == nil {
		liveKept.ppp = map[string]livePPP{}
	}
	liveKept.ppp[p.Name] = p
}

func liveDropPPP(name string) {
	liveKept.Lock()
	defer liveKept.Unlock()
	delete(liveKept.ppp, name)
}

// takeLivePPP returns the program that the previous process ran for name.
func takeLivePPP(name string) (livePPP, bool) {
	liveKept.Lock()
	defer liveKept.Unlock()
	i := slices.IndexFunc(liveKept.pppFrom, func(p livePPP) bool { return p.Name == name })
	if i < 0 {
		return livePPP{}, false
	}
	p := liveKept.pppFrom[i]
	liveKept.pppFrom = slices.Concat(liveKept.pppFrom[:i], liveKept.pppFrom[i+1:])
	return p, true
}
