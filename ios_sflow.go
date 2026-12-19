package main

// IOS grammar of the sFlow agent (sflow.go), as on NX-OS: "sflow ..." in global
// configuration mode.

import (
	"fmt"
	"slices"
	"strconv"
)

func (b *iosB) sflowCfg() *SFlowConfig {
	if b.c.SFlow == nil {
		b.c.SFlow = &SFlowConfig{}
	}
	return b.c.SFlow
}

func addSFlowGrammar(g map[string]*cliNode) {
	num := func(word, help, rng string, f func(s *SFlowConfig, v int)) *cliNode {
		return kw(word, help, param(rng, help).set(func(b *iosB, t []string) error {
			v, err := strconv.Atoi(t[len(t)-1])
			if err != nil {
				return fmt.Errorf("bad number %q", t[len(t)-1])
			}
			f(b.sflowCfg(), v)
			return nil
		}))
	}
	collector := func(b *iosB, t []string) error {
		s := b.sflowCfg()
		s.Collector, s.VRF = t[2], ""
		if len(t) > 4 && t[3] == "vrf" {
			s.VRF = t[4]
		}
		return nil
	}
	agent := func(b *iosB, t []string) error { b.sflowCfg().AgentIP = t[2]; return nil }
	ifName := param("WORD", "Interface to sample")
	ifName.interfaceArg = true
	g[modeGlobal].children = append(g[modeGlobal].children, kw("sflow", "sFlow agent",
		kw("collector-ip", "sFlow collector address",
			addrParam("Collector address", collector,
				kw("vrf", "VRF of the collector", param("WORD", "VRF name").set(collector)))...),
		num("collector-port", "Collector UDP port", "<1-65535>", func(s *SFlowConfig, v int) { s.Port = v }),
		num("sampling-rate", "One in N received packets is sampled", "<1-1073741824>", func(s *SFlowConfig, v int) { s.SamplingRate = v }),
		num("counter-poll-interval", "Seconds between counter samples (0: none)", "<0-3600>", func(s *SFlowConfig, v int) {
			s.PollInterval, s.NoPoll = v, v == 0
		}),
		num("max-sampled-size", "Bytes of each sampled packet sent", "<64-256>", func(s *SFlowConfig, v int) { s.MaxHeader = v }),
		num("max-datagram-size", "Largest datagram sent to the collector", "<200-9000>", func(s *SFlowConfig, v int) { s.MaxDatagram = v }),
		kw("agent-ip", "Agent address in the datagrams", addrParam("Agent address", agent)...),
		kw("data-source", "Where packets are sampled",
			kw("interface", "Sample the packets an interface receives",
				ifName.set(func(b *iosB, t []string) error {
					s := b.sflowCfg()
					if !slices.Contains(s.Interfaces, t[3]) {
						s.Interfaces = append(s.Interfaces, t[3])
					}
					return nil
				}).many().key(4))),
	))
}

func renderSFlow(w func(depth int, f string, a ...any), sep func(), c *Config) {
	s := c.SFlow
	if s == nil {
		return
	}
	if s.Collector != "" {
		if s.VRF != "" {
			w(0, "sflow collector-ip %s vrf %s", s.Collector, s.VRF)
		} else {
			w(0, "sflow collector-ip %s", s.Collector)
		}
	}
	if s.Port != 0 {
		w(0, "sflow collector-port %d", s.Port)
	}
	if s.SamplingRate != 0 {
		w(0, "sflow sampling-rate %d", s.SamplingRate)
	}
	if s.PollInterval != 0 || s.NoPoll {
		w(0, "sflow counter-poll-interval %d", s.PollInterval)
	}
	if s.MaxHeader != 0 {
		w(0, "sflow max-sampled-size %d", s.MaxHeader)
	}
	if s.MaxDatagram != 0 {
		w(0, "sflow max-datagram-size %d", s.MaxDatagram)
	}
	if s.AgentIP != "" {
		w(0, "sflow agent-ip %s", s.AgentIP)
	}
	for _, i := range s.Interfaces {
		w(0, "sflow data-source interface %s", i)
	}
	sep()
}
