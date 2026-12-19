package main

// The run-time side of the wave B tunnel settings in the per-tunnel unit (units.go):
// preparing a tunnel for creation, and the monitor (keepalives, host name
// destinations, gre_keepalive.go) and NHRP (nhrp.go) that run while it exists.

import (
	"context"
	"log/slog"
	"slices"
)

// prepare resolves what create needs from the rest of the configuration: the source
// address, a VXLAN group's underlay device, and a stand-in for a destination that is
// a host name (the monitor sets the real one and keeps the tunnel down until then).
func (g *GREConfig) prepare(c *Config) error {
	source, err := g.resolveSource(c.Interfaces)
	if err != nil {
		return err
	}
	g.Source = source
	g.mcastDev = vxlanMcastDev(c, g)
	if g.hostDestination() {
		g.Destination = unresolvedRemote(g.mode().outer6)
	}
	return nil
}

// tunnelMonOpsFor is the monitor's kernel side; tests replace it.
var tunnelMonOpsFor = func() tunnelMonOps { return kernelTunnelOps{} }

// startTunnelExtras starts what runs beside a tunnel device: conf is the tunnel as
// configured, g as created (addresses resolved).
func (r *Router) startTunnelExtras(uname, name string, conf, g GREConfig) {
	if conf.needsMonitor() {
		// the monitor sets the tunnel down: IPv6 addresses must survive that, and the
		// far end's keepalives carry our own address as the inner source
		_ = writeSysctl("net/ipv6/conf/"+name+"/keep_addr_on_down", "1")
		if conf.Keepalive != nil {
			if err := writeSysctl("net/ipv4/conf/"+name+"/accept_local", "1"); err != nil {
				slog.Warn("tunnel keepalive: the far end's keepalives will not be reflected", "if", name, "err", err)
			}
		}
		g.Destination = conf.Destination
		mon := newTunnelMonitor(name, g, tunnelMonOpsFor(), func() bool {
			c := r.config()
			i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name })
			return i >= 0 && c.Interfaces[i].Shutdown
		})
		r.launch(uname, "tunnel "+name, func(ctx context.Context) error {
			mon.run(ctx.Done())
			return nil
		})
	}
	if conf.NHRP != nil {
		r.startNHRP(uname, name, g) // nhrp_run.go
	}
}

// l2TunnelUnits names the units of the tunnels that carry Ethernet: the layer 2 unit
// that makes them bridge ports must run after them, and again when they are rebuilt.
func l2TunnelUnits(cfgs ...*Config) []string {
	var out []string
	for _, c := range cfgs {
		if c == nil {
			continue
		}
		for _, ic := range c.Interfaces {
			if ic.GRE != nil && ic.GRE.mode().l2 && !slices.Contains(out, "gre "+ic.Name) {
				out = append(out, "gre "+ic.Name)
			}
		}
	}
	slices.Sort(out)
	return out
}
