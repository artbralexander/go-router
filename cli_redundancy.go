package main

// Show and clear commands of the HA additions: "show redundancy", "show
// conntrack sync [statistics|cache]", "clear conntrack sync [statistics]".

import (
	"fmt"
	"strings"
	"time"
)

// redundancyShowNode is "show redundancy".
func redundancyShowNode() *cliNode {
	return kw("redundancy", "High availability summary: VRRP, sync groups, conntrack and configuration sync, last transitions", cfgSyncShowNode()).
		do(func(c *cliCtx, _ []string) error { return c.showRedundancy() })
}

// ctSyncShowNode is "show conntrack sync ...", under "show conntrack".
func ctSyncShowNode() *cliNode {
	return kw("sync", "Connection tracking synchronisation with the HA peer",
		kw("statistics", "Message and event counters").do(func(c *cliCtx, _ []string) error { return c.showCTSync(true) }),
		kw("cache", "The connections the peer sent (committed when this router becomes master)").
			do(func(c *cliCtx, _ []string) error { return c.showCTSyncCache() }),
	).do(func(c *cliCtx, _ []string) error { return c.showCTSync(false) })
}

// ctSyncClearNode is "clear conntrack sync [statistics]", under "clear conntrack".
func ctSyncClearNode() *cliNode {
	run := func(what string) func(c *cliCtx, _ []string) error {
		return func(c *cliCtx, _ []string) error {
			var r map[string]string
			path := "/api/conntrack/sync/clear"
			if what != "" {
				path += "?what=" + what
			}
			if err := c.natPost(path, &r); err != nil {
				return err
			}
			if what == "" {
				fmt.Fprintln(c.out, "Cache cleared; the whole table was requested from the peer")
			}
			return nil
		}
	}
	return kw("sync", "Drop the synchronisation cache and ask the peer for its whole table",
		kw("statistics", "Reset the counters only").do(run("statistics")),
	).do(run(""))
}

func haAgo(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return time.Since(t).Truncate(time.Second).String() + " ago"
}

func (c *cliCtx) showCTSync(stats bool) error {
	var s CTSyncStatus
	if err := c.get("/api/conntrack/sync", &s); err != nil {
		return err
	}
	if !stats {
		fmt.Fprintf(c.out, "Conntrack sync on %s", s.Interface)
		if s.VRF != "" {
			fmt.Fprintf(c.out, " (vrf %s)", s.VRF)
		}
		fmt.Fprintf(c.out, ", %s, UDP port %d\n", s.Transport, s.Port)
		if s.Error != "" {
			fmt.Fprintf(c.out, "  Error: %s\n", s.Error)
		}
		role := "backup"
		if s.Master {
			role = "master"
		}
		grp := s.Group
		if grp == "" {
			grp = "any VRRP group"
		}
		fmt.Fprintf(c.out, "  Node %s, %s (sync group %s)\n", s.Node, role, grp)
		fmt.Fprintf(c.out, "  Peer %s", s.Peer)
		if s.PeerNode != "" {
			pr := "backup"
			if s.PeerMaster {
				pr = "master"
			}
			fmt.Fprintf(c.out, ": node %s at %s, %s, last heard %s", s.PeerNode, s.PeerAddress, pr, haAgo(s.PeerLastHeard))
		}
		fmt.Fprintln(c.out)
		synced := "no (waiting for a bulk transfer)"
		if s.Synced {
			synced = "yes"
		}
		fmt.Fprintf(c.out, "  Synchronised: %s; cache %d connections\n", synced, s.CacheEntries)
		fmt.Fprintf(c.out, "  Bulk transfers: last received %s, last sent %s, every %ds\n", haAgo(s.LastBulkRx), haAgo(s.LastBulkTx), s.ResyncSec)
		if s.SplitBrain {
			fmt.Fprintln(c.out, "  SPLIT BRAIN: the peer is master too")
		}
		if lc := s.LastCommit; lc != nil {
			fmt.Fprintf(c.out, "  Last commit %s: %d connections, %d created, %d already present, %d failed, %d ms\n",
				haAgo(lc.At), lc.Entries, lc.Created, lc.Updated, lc.Failed, lc.DurationMS)
			if lc.Error != "" {
				fmt.Fprintf(c.out, "    %s\n", lc.Error)
			}
		}
	}
	st := s.Stats
	w := c.tab()
	rows := []struct {
		name string
		v    uint64
	}{{"Messages sent", st.TxMessages}, {"Messages received", st.RxMessages}, {"Updates sent", st.TxUpdates},
		{"Destroys sent", st.TxDestroys}, {"Updates received", st.RxUpdates}, {"Destroys received", st.RxDestroys},
		{"Send errors", st.TxErrors}, {"Authentication failures", st.RxAuthFailures}, {"Malformed messages", st.RxErrors},
		{"Stale (clock window)", st.RxStale}, {"Duplicates or replays", st.RxDuplicates}, {"Lost messages", st.LostMessages},
		{"Bulk requests sent", st.BulkRequests}, {"Bulk requests received", st.BulkAsked}, {"Bulk transfers sent", st.BulksSent},
		{"Bulk transfers received", st.BulksReceived}, {"Kernel event overflows", st.EventOverflows}, {"Peer restarts", st.PeerRestarts},
		{"Split brains", st.SplitBrains}, {"Commits", st.Commits}, {"Local events ignored", st.Ignored}}
	if !stats {
		fmt.Fprintln(c.out, "  Counters:")
	}
	for _, r := range rows {
		fmt.Fprintf(w, "    %s\t%d\n", r.name, r.v)
	}
	return w.Flush()
}

func (c *cliCtx) showCTSyncCache() error {
	var es []CTEntry
	if err := c.get("/api/conntrack/sync/cache", &es); err != nil {
		return err
	}
	if len(es) == 0 {
		fmt.Fprintln(c.out, "No connections in the cache")
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Proto\tOriginal\tReply\tState\tZone\tMark\tTimeout")
	for _, e := range es {
		zone := "-"
		if z := e.zoneID(); z != 0 {
			zone = fmt.Sprint(z)
			if e.VRF != "" {
				zone += " (" + e.VRF + ")"
			}
		}
		state := e.State
		if state == "" {
			state = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%#x\t%d\n", e.Proto, e.Original, e.Reply, state, zone, e.Mark, e.Timeout)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%d connections\n", len(es))
	return nil
}

func (c *cliCtx) showRedundancy() error {
	var s RedundancyStatus
	if err := c.get("/api/redundancy", &s); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Router started %s\n", haAgo(s.BootTime))
	if len(s.Groups)+len(s.HSRP) == 0 {
		fmt.Fprintln(c.out, "No VRRP or HSRP groups")
	}
	for _, groups := range [][]VRRPStatus{s.Groups, s.HSRP} { // VRRP, then HSRP
		if len(groups) == 0 {
			continue
		}
		if groups[0].Protocol != "" {
			fmt.Fprintln(c.out, "HSRP:")
		}
		w := c.tab()
		fmt.Fprintln(w, "Interface\tGrp\tA-F\tVRF\tPri\tState\tSince\tSync group\tFlags")
		for _, g := range groups {
			var fl []string
			if g.SplitBrain {
				fl = append(fl, "split-brain")
			}
			if g.SyncSplitBrain {
				fl = append(fl, "sync-split-brain")
			}
			if g.Reason != "" {
				fl = append(fl, g.Reason)
			}
			sg := g.SyncGroup
			if sg == "" {
				sg = "-"
			}
			since := "-"
			if !g.LastChange.IsZero() {
				since = time.Since(g.LastChange).Truncate(time.Second).String()
			}
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", g.Interface, g.ID, famShort(g.Family), g.VRF, g.EffectivePriority,
				strings.ToUpper(g.State), since, sg, strings.Join(fl, "; "))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	for _, g := range s.SyncGroups {
		fmt.Fprintf(c.out, "Sync group %s: %s (%s)\n", g.Name, strings.ToUpper(g.State), strings.Join(g.Members, ", "))
	}
	for _, d := range s.Delays {
		fmt.Fprintf(c.out, "VRRP delay on %s: minimum %ds, reload %ds\n", d.Interface, d.Minimum, d.Reload)
	}
	if y := s.Sync; y != nil {
		role := "backup"
		if y.Master {
			role = "master"
		}
		fmt.Fprintf(c.out, "Conntrack sync on %s (%s): %s, peer %s, cache %d connections", y.Interface, y.Transport, role, y.Peer, y.CacheEntries)
		if y.Synced {
			fmt.Fprint(c.out, ", synchronised")
		}
		if y.SplitBrain {
			fmt.Fprint(c.out, ", SPLIT BRAIN")
		}
		fmt.Fprintln(c.out)
		if lc := y.LastCommit; lc != nil {
			fmt.Fprintf(c.out, "  Last commit %s: %d created, %d already present, %d failed\n", haAgo(lc.At), lc.Created, lc.Updated, lc.Failed)
		}
	}
	if y := s.ConfigSync; y != nil {
		fmt.Fprintf(c.out, "Configuration sync on %s with %s: %s", y.Interface, y.Peer, strings.ToUpper(y.State))
		if y.Detail != "" {
			fmt.Fprintf(c.out, " (%s)", y.Detail)
		}
		fmt.Fprintln(c.out)
	}
	if len(s.Transitions) > 0 {
		fmt.Fprintln(c.out, "Last transitions:")
		w := c.tab()
		for i := len(s.Transitions) - 1; i >= 0; i-- {
			t := s.Transitions[i]
			proto := ""
			if t.Protocol != "" {
				proto = t.Protocol + " "
			}
			r := ""
			if t.Reason != "" {
				r = "(" + t.Reason + ")"
			}
			fmt.Fprintf(w, "  %s\t%s%s %d %s\t%s -> %s\t%s\n", t.Time.Local().Format("2006-01-02 15:04:05"), proto, t.Interface, t.ID,
				famShort(t.Family), t.From, t.To, r)
		}
		return w.Flush()
	}
	return nil
}
