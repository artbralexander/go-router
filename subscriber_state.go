package main

// What outlives the daemon: the sessions, which go on in the kernel while it is away, and
// the ends of sessions that no accounting server has taken yet. And Accounting-On, which
// tells the servers after a boot that nothing of before is left (RFC 2866 5.1).
//
// A server must never have a session open that nobody will close. So a Start leaves only
// when the file with the session is written, and a Stop stays in the file until a server
// has it.

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	subStateFile = "/run/bgprouter/subscribers.json"
	bootSeenFile = "/run/bgprouter/boot"
)

type subSavedEnd = vpnRecord

// subSaved has times as distances from At, the kernel's clock: the date may be set.
type subSaved struct {
	Boot     string         `json:"boot"`
	At       uint64         `json:"at"`
	Sessions []subSavedSess `json:"sessions"`
	Ends     []subSavedEnd  `json:"ends,omitempty"`
}

type subSavedSess struct {
	Port    string        `json:"port"`
	Index   int           `json:"index"`
	MAC     string        `json:"mac,omitempty"`
	Host    netip.Prefix  `json:"host,omitzero"`
	VRF     string        `json:"vrf,omitempty"`
	ID      string        `json:"id"`
	User    string        `json:"user"`
	Method  string        `json:"method"`
	Radius  bool          `json:"radius,omitempty"`
	Grant   subGrant      `json:"grant"`
	Filter  string        `json:"filter,omitempty"`
	Speed   userSpeed     `json:"speed"`
	Rate    subPolicyRate `json:"rate"`
	Addrs   []subSavedIP  `json:"addresses,omitempty"`
	Lease   time.Duration `json:"lease,omitempty"` // left
	Remote  string        `json:"remote_id,omitempty"`
	Circuit string        `json:"circuit_id,omitempty"`
	Name    string        `json:"hostname,omitempty"`
	Limit   time.Duration `json:"limit,omitempty"`
	Idle    time.Duration `json:"idle,omitempty"`
	Left    time.Duration `json:"left,omitempty"` // of Limit
	Begun   time.Duration `json:"begun"`          // ago
	IsUp    bool          `json:"up"`
	Up      time.Duration `json:"up_since"`
	Active  time.Duration `json:"active"`
	Acct    string        `json:"accounting_list,omitempty"`
	AcctID  string        `json:"accounting_id,omitempty"`
	Last    time.Duration `json:"last_record,omitempty"`
	Every   time.Duration `json:"interim,omitempty"`
	In      espUsage      `json:"in"`
	Out     espUsage      `json:"out"`
}

type subSavedIP struct {
	P   netip.Prefix `json:"address"`
	How string       `json:"how"`
}

func (x *subscribers) saved1(s *subSess, now time.Time) subSavedSess {
	v := subSavedSess{Port: s.Key.Port, Index: x.ports[s.Key.Port].idx, Host: s.Key.Host, VRF: s.VRF, ID: s.ID, User: s.User, Method: s.Method, Radius: s.Radius,
		Grant: s.Grant, Filter: s.Filter, Speed: s.Speed, Rate: s.rate, Remote: s.Remote, Circuit: s.Circuit, Name: s.Name, Limit: s.Limit, Idle: s.Idle,
		Begun: now.Sub(s.Begun), Active: now.Sub(s.Active), In: s.In, Out: s.Out}
	if !s.lines.Routed {
		v.MAC = hex.EncodeToString(s.Key.MAC[:])
	}
	for _, a := range s.Addrs {
		v.Addrs = append(v.Addrs, subSavedIP{a.P, a.How})
	}
	left := func(t time.Time) time.Duration {
		if t.IsZero() {
			return 0
		}
		return max(1, t.Sub(now))
	}
	v.Lease, v.Left = left(s.Lease), left(s.Until)
	if v.IsUp = !s.Up.IsZero(); v.IsUp {
		v.Up = now.Sub(s.Up)
	}
	if s.Acct.ID != "" {
		v.Acct, v.AcctID, v.Last, v.Every = s.Acct.List, s.Acct.ID, now.Sub(s.Acct.Last), s.Acct.Every
	}
	return v
}

// flush writes the file and then lets the records go that were made before. It is called
// without the lock, and writes less often the longer that takes.
func (x *subscribers) flush(force bool) {
	x.filing.Lock()
	defer x.filing.Unlock()
	x.mu.Lock()
	now := x.now()
	if x.k == nil && len(x.records) == 0 || !x.dirty && len(x.records) == 0 || !force && now.Sub(x.saved) < x.pause {
		x.mu.Unlock()
		return
	}
	began := time.Now()
	records := x.records
	x.records, x.dirty, x.saved = nil, false, now
	for i := range records {
		r := &records[i]
		if r.Status != radAcctStop {
			continue
		}
		x.ending[r.ID] = *r
		r.Done = func() {
			x.mu.Lock()
			delete(x.ending, r.ID)
			x.dirty = true
			x.mu.Unlock()
		}
	}
	f := subSaved{Sessions: make([]subSavedSess, 0, len(x.sess))}
	open := x.k != nil
	if open {
		f.Boot, f.At = x.k.Boot(), x.k.Now()
	}
	for _, s := range x.sess {
		f.Sessions = append(f.Sessions, x.saved1(s, now))
	}
	for _, id := range sortedKeys(x.ending) {
		f.Ends = append(f.Ends, x.ending[id])
	}
	x.mu.Unlock()
	if open {
		b, err := json.Marshal(f)
		if err == nil {
			err = os.MkdirAll(filepath.Dir(x.file), 0o755)
		}
		if err == nil {
			err = dot1xWriteState(x.file, b)
		}
		if err != nil {
			slog.Warn("subscribers: saving the sessions failed", "err", err)
		}
	}
	x.mu.Lock()
	x.pause = min(max(20*time.Since(began), time.Second), 10*time.Second)
	x.mu.Unlock()
	for _, r := range records {
		x.acct.Account(r)
	}
}

// restore takes over the sessions of the previous run on interfaces that are still the
// same. The others are over, which accounting is told. The caller has the lock.
func (x *subscribers) restore() {
	b, err := os.ReadFile(x.file)
	if err != nil {
		return
	}
	var f subSaved
	if err := json.Unmarshal(b, &f); err != nil {
		slog.Warn("subscribers: the saved sessions cannot be read; hosts have to begin again", "err", err)
		return
	}
	now, kernel := x.now(), x.k.Now()
	same := f.Boot == x.k.Boot() && f.At <= kernel
	gone := time.Duration(0)
	if same {
		gone = time.Duration(kernel - f.At)
	}
	for _, r := range f.Ends {
		x.records = append(x.records, r)
	}
	for n, p := range x.ports {
		if p.idx = x.k.Index(n); p.idx != 0 {
			p.nets, p.down = x.k.Nets(n), true
			if err := x.putOwn(p); err != nil {
				slog.Warn("subscribers", "err", err)
			}
		}
	}
	n := 0
	for _, v := range f.Sessions {
		p := x.ports[v.Port]
		s := &subSess{Key: subKey{Port: v.Port, Host: v.Host}, ID: v.ID, VRF: v.VRF, User: v.User, Method: v.Method, Radius: v.Radius, Grant: v.Grant,
			Filter: v.Filter, Speed: v.Speed, rate: v.Rate, Remote: v.Remote, Circuit: v.Circuit, Name: v.Name, Limit: v.Limit, Idle: v.Idle,
			Begun: now.Add(-v.Begun - gone), Active: now, In: v.In, Out: v.Out, Base: [2]espUsage{v.In, v.Out}}
		mac, err := hex.DecodeString(v.MAC)
		if v.MAC != "" && err == nil && len(mac) == 6 {
			s.Key.MAC = [6]byte(mac)
		}
		if v.IsUp {
			s.Up = now.Add(-v.Up - gone)
		}
		if v.Lease > 0 {
			s.Lease = now.Add(v.Lease - gone)
		}
		if v.Left > 0 {
			s.Until = now.Add(v.Left - gone)
		}
		if v.AcctID != "" {
			s.Acct = vpnSession{ID: v.AcctID, List: v.Acct, Since: s.Up, Last: now.Add(-v.Last - gone), Every: v.Every}
		}
		for _, a := range v.Addrs {
			s.Addrs = append(s.Addrs, subAddr{a.P, a.How, now})
		}
		if same && p != nil && p.idx != 0 && p.idx == v.Index && p.line.VRF == v.VRF && p.line.Routed == v.Host.IsValid() && x.sess[s.Key] == nil {
			s.lines = p.line
			if err := x.install(p, s); err == nil {
				n++
				continue
			} else {
				slog.Warn("subscribers: a session of the previous run is lost", "host", s.Key.String(), "err", err)
				x.remove(s)
			}
		}
		if s.Acct.ID != "" {
			cause := vpnCause(subWhyLost)
			if !same {
				cause = radTermAdminReboot
			}
			x.record(s, radAcctStop, cause)
		}
	}
	if n > 0 {
		slog.Info("subscribers: sessions of the previous run continue", "sessions", n)
	}
}

// ---------------------------------------------------------------- Accounting-On

const (
	radAcctOn    = 7
	acctOnWithin = time.Minute
)

// acctHold is there while the servers are told that the router has booted: records of
// sessions wait, for the server closes everything that it knows when it hears that.
var acctHold atomic.Pointer[chan struct{}]

// bootFirst: this is the first start of the daemon since the system booted, and the
// interfaces are not up yet. No session of any kind can be older.
var bootFirst atomic.Bool

func acctWait() {
	if ch := acctHold.Load(); ch != nil {
		<-*ch
	}
}

// noteBoot finds out whether the system has booted since the last start.
func noteBoot() {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return
	}
	id := strings.TrimSpace(string(b))
	if old, _ := os.ReadFile(bootSeenFile); string(old) == id {
		return
	}
	bootFirst.Store(true)
	if err := os.MkdirAll(filepath.Dir(bootSeenFile), 0o755); err == nil {
		err = os.WriteFile(bootSeenFile, []byte(id), 0o644)
	}
	if err != nil {
		slog.Warn("the boot cannot be noted", "err", err)
	}
}

// acctOn tells every accounting server of the subscribers that the router has booted, and
// goes on asking those that do not answer for a minute.
func acctOn(client *dot1xClient) {
	e := client.engine()
	if !e.active() {
		return
	}
	l, ok := findAAAList(e.cfg.AcctNetwork, "default", 0)
	if !ok {
		return
	}
	servers := client.serversOf(e, l, "acct")
	seen := map[string]bool{}
	servers = slices.DeleteFunc(servers, func(s dot1xServer) bool { old := seen[s.s.Name]; seen[s.s.Name] = true; return old })
	if len(servers) == 0 {
		return
	}
	ch := make(chan struct{})
	if !acctHold.CompareAndSwap(nil, &ch) {
		return
	}
	id, end := newAuditID()[:16], time.Now().Add(acctOnWithin)
	ctx, cancel := context.WithDeadline(context.Background(), end)
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_, err := e.radiusExchange(ctx, s.g, s.s, s.s.acctPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
					return acctOnRequest(id, e.nas, local, []byte(s.s.Key))
				})
				if err == nil {
					slog.Info("subscribers: the accounting server knows that the router has booted", "server", s.s.Name)
					return
				}
				select {
				case <-ctx.Done():
					slog.Warn("subscribers: an accounting server was not told that the router has booted", "server", s.s.Name, "err", err)
					return
				case <-time.After(2 * time.Second):
				}
			}
		}()
	}
	go func() {
		wg.Wait()
		cancel()
		acctHold.Store(nil)
		close(ch)
	}()
}

func acctOnRequest(id, nas string, local netip.Addr, secret []byte) ([]byte, *radiusPacket, error) {
	p, err := newRadiusRequest(radAccountingRequest)
	if err != nil {
		return nil, nil, err
	}
	p.addInt(radAcctStatusType, radAcctOn)
	p.addString(radAcctSessionID, id)
	radiusNAS(p, nas, local)
	p.addInt(radAcctAuthentic, radAuthenticRADIUS)
	b, err := radiusAccountingRequest(p, secret)
	return b, p, err
}

// ---------------------------------------------------------------- text for the kernel

// subQueueTC makes and removes the classes of sessions, in one call of tc.
func subQueueTC(dev string, set map[uint32]uint64, del []uint32, reset bool) error {
	sessQoSDevs.Store(dev, true)
	var b []string
	add := func(f string, a ...any) { b = append(b, fmt.Sprintf(f, a...)) }
	if reset {
		if ours, err := qosOurRoots(dev); err == nil && ours[dev] {
			_ = qosDelRoot(dev)
		}
		// default 0: what belongs to no session is not held up
		add("qdisc replace dev %s root handle %x: htb default 0", dev, qosMajor)
	}
	slices.Sort(del)
	for _, n := range del {
		add("class del dev %s classid %x:%x", dev, qosMajor, n)
	}
	for _, n := range slices.Sorted(maps.Keys(set)) {
		r := set[n]
		add("class replace dev %s parent %x: classid %x:%x htb rate %dbit ceil %dbit quantum %d", dev, qosMajor, qosMajor, n, r, r, qosQuantum(r))
		// small, for there are thousands
		add("qdisc replace dev %s parent %x:%x handle %x: fq_codel limit 1024 flows 128 memory_limit 2mb", dev, qosMajor, n, n)
	}
	if len(b) == 0 {
		return nil
	}
	return qosTCBatch(b)
}

// subGreeting is a frame that asks a host for its own address: it learns the sender's.
func subGreeting(to, from [6]byte, own, host netip.Addr) []byte {
	f := append(append([]byte(nil), to[:]...), from[:]...)
	if own.Is4() {
		f = append(f, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
		f = append(append(f, from[:]...), own.AsSlice()...)
		f = append(append(f, make([]byte, 6)...), host.AsSlice()...)
		return append(f, make([]byte, 60-len(f))...)
	}
	m := append([]byte{135, 0, 0, 0, 0, 0, 0, 0}, host.AsSlice()...)
	m = append(append(m, 1, 1), from[:]...)
	binary.BigEndian.PutUint16(m[2:], vrrp6Checksum(own, host, 58, m))
	f = append(f, 0x86, 0xdd, 0x60, 0, 0, 0, 0, byte(len(m)), 58, 255)
	return append(append(append(f, own.AsSlice()...), host.AsSlice()...), m...)
}

var errNoSubscribers = errors.New("no interface has subscribers (ip subscriber)")
