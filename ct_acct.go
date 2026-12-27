package main

import (
	"log/slog"
	"sync"
)

// Connection accounting (net.netfilter.nf_conntrack_acct) counts the packets and bytes of
// each connection. Flow export, flowtables and application recognition need it, so it
// has one owner: on while anybody holds it, afterwards what it was before.

const ctAcctPath = "net/netfilter/nf_conntrack_acct"

type ctAcctOwner struct {
	mu    sync.Mutex
	held  map[string]bool
	saved string
	// faked in the tests
	read  func(string) (string, error)
	write func(string, string) error
}

var ctAcct = ctAcctOwner{read: readSysctl, write: writeSysctl}

// hold turns accounting on for a user.
func (a *ctAcctOwner) hold(who string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.held) == 0 {
		v, err := a.read(ctAcctPath)
		if err != nil {
			return err
		}
		a.saved = v
	}
	if a.held == nil {
		a.held = map[string]bool{}
	}
	a.held[who] = true
	if v, err := a.read(ctAcctPath); err == nil && v == "1" {
		return nil
	}
	return a.write(ctAcctPath, "1")
}

func (a *ctAcctOwner) release(who string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.held[who] {
		return
	}
	delete(a.held, who)
	if len(a.held) == 0 && a.saved != "1" {
		if err := a.write(ctAcctPath, a.saved); err != nil {
			slog.Debug("conntrack accounting cannot be restored", "err", err)
		}
	}
}
