package main

// The policers of a policy-map class: the two-colour one, the single-rate
// three-colour marker of RFC 2697 ("police cir C bc B be E ... violate-action A"),
// the two-rate one of RFC 2698 ("police cir C pir P ..."), and the same three in
// packets per second ("police rate N pps", as IOS has for the control plane).
//
// Each colour decision is an nftables token bucket ("limit rate over"), which takes
// a packet's tokens only when the packet is within it:
//
//   - RFC 2698, colour blind: a packet above the peak bucket (PIR, be) violates;
//     otherwise one above the committed bucket (CIR, bc) exceeds and has taken from
//     the peak bucket only; otherwise it conforms and has taken from both. Two
//     limits in this order are exactly that.
//   - RFC 2697: the tokens arrive at the CIR into the committed bucket and overflow
//     into the excess one. The sum of the two is itself a bucket filled at the CIR
//     that holds bc + be and that every packet which does not violate takes from.
//     So the first limit has the CIR and bc + be, the second the CIR and bc. The
//     difference is a packet that fits into what both buckets hold together but into
//     neither alone: it exceeds here and violates in the RFC. What it took is missing
//     for the next packets, so the colours differ now and then by a packet, and the
//     bytes of each colour stay the same but for a few packets.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// threeColour says whether the policer has a violate action of its own.
func (p *QoSPolice) threeColour() bool { return p.PIR != 0 || p.Be != 0 || p.Violate != "" }

// exceedAction and violateAction are the actions in effect.
func (p *QoSPolice) exceedAction() (string, int) {
	if p.Exceed == "" {
		return "drop", 0
	}
	return p.Exceed, p.ExceedDSCP
}

func (p *QoSPolice) violateAction() (string, int) {
	if p.Violate == "" {
		return p.exceedAction()
	}
	return p.Violate, p.ViolateDSCP
}

// policeBc is the committed burst: IOS's default is a quarter second at the CIR,
// at least 1500 bytes (or one packet).
func (p *QoSPolice) policeBc() uint64 { return p.burst(p.Bc, p.CIR) }

// policeBe is the excess burst (the peak burst with a PIR), with the same default
// at the rate that fills it.
func (p *QoSPolice) policeBe() uint64 {
	if p.PIR != 0 {
		return p.burst(p.Be, p.PIR)
	}
	if p.Be == 0 {
		return p.policeBc()
	}
	return p.Be
}

func (p *QoSPolice) burst(set, rate uint64) uint64 {
	switch {
	case set != 0:
		return set
	case p.PPS:
		return max(1, rate/4)
	}
	return max(1500, rate/8/4)
}

// limit is the nftables expression that matches the packets above a rate.
func (p *QoSPolice) limit(rate, burst uint64) string {
	burst = min(burst, 1<<32-1) // the kernel's attribute has 32 bits
	if p.PPS {
		return fmt.Sprintf("limit rate over %d/second burst %d packets", rate, burst)
	}
	return fmt.Sprintf("limit rate over %d bytes/second burst %d bytes", max(rate/8, 1), burst)
}

func (p *QoSPolice) violateLimit() string {
	if p.PIR != 0 {
		return p.limit(p.PIR, p.policeBe())
	}
	return p.limit(p.CIR, p.policeBc()+p.policeBe())
}

func (p *QoSPolice) exceedLimit() string { return p.limit(p.CIR, p.policeBc()) }

func (p *QoSPolice) validateRates() error {
	if p.PPS {
		switch {
		case p.CIR < 1 || p.CIR > 20_000_000 || p.PIR > 20_000_000:
			return errors.New("police rate must be 1-20000000 pps")
		case p.Bc > 20_000_000 || p.Be > 20_000_000:
			return errors.New("police burst must be 1-20000000 packets")
		}
	} else {
		if p.CIR < 8000 {
			return errors.New("police cir must be at least 8000 bit/s")
		}
		if p.Bc != 0 && p.Bc < 1000 {
			return errors.New("police bc must be at least 1000 bytes")
		}
		if p.Be != 0 && p.Be < 1000 {
			return errors.New("police be must be at least 1000 bytes")
		}
	}
	if p.PIR != 0 && p.PIR < p.CIR {
		return errors.New("police: the peak rate (pir) must not be below the committed rate (cir)")
	}
	return nil
}

// policeChains writes a class's policer into the chain name; rest is what a packet
// goes on to after it.
func (w *qosNftWriter) policeChains(name string, p *QoSPolice, key func(string) string, rest []string) {
	w.add(name+"_r", rest)
	rules := []string{"counter " + key("classified")}
	if p.threeColour() {
		a, v := p.violateAction()
		w.add(name+"_v", qosPoliceAction(a, v, name+"_r"))
		rules = append(rules, p.violateLimit()+" counter goto "+name+"_v "+key("violated"))
	}
	a, v := p.exceedAction()
	w.add(name+"_x", qosPoliceAction(a, v, name+"_r"))
	rules = append(rules, p.exceedLimit()+" counter goto "+name+"_x "+key("exceeded"), "counter "+key("conformed"))
	w.add(name, append(rules, qosPoliceAction(p.Conform, p.ConformDSCP, name+"_r")...))
}

func qosPoliceAction(a string, dscp int, next string) []string {
	switch a {
	case "drop":
		return []string{"drop"}
	case "set-dscp-transmit", "set-prec-transmit":
		return append(qosSetDSCP(dscp), "goto "+next)
	}
	return []string{"goto " + next}
}

// ---------------------------------------------------------------- grammar

// policeNumber are the options with a number: the field each sets.
func (p *QoSPolice) number(opt string) *uint64 {
	if p.PPS {
		return map[string]*uint64{"burst": &p.Bc, "peak-rate": &p.PIR, "peak-burst": &p.Be}[opt]
	}
	return map[string]*uint64{"bc": &p.Bc, "pir": &p.PIR, "be": &p.Be}[opt]
}

// parsePolice reads "police [cir] BPS [OPTIONS]" or "police rate N pps [OPTIONS]".
func parsePolice(t []string) (*QoSPolice, error) {
	p := &QoSPolice{}
	i := 1
	switch t[i] {
	case "cir":
		i++
	case "rate":
		p.PPS = true
		i++
	}
	v, err := strconv.ParseUint(t[i], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("bad rate %q", t[i])
	}
	p.CIR = v
	seen := map[string]bool{}
	for i++; i < len(t); i++ {
		opt := t[i]
		if p.PPS && (opt == "pps" || opt == "packets") {
			continue
		}
		if seen[opt] {
			return nil, fmt.Errorf("%s given twice", opt)
		}
		seen[opt] = true
		if i+1 >= len(t) {
			return nil, fmt.Errorf("incomplete %s", opt)
		}
		if n := p.number(opt); n != nil {
			if *n, err = strconv.ParseUint(t[i+1], 10, 64); err != nil {
				return nil, fmt.Errorf("bad %s %q", opt, t[i+1])
			}
			i++
			continue
		}
		act, dscp := t[i+1], 0
		i++
		switch act {
		case "set-dscp-transmit", "set-prec-transmit":
			if i+1 >= len(t) {
				return nil, fmt.Errorf("%s needs a value", act)
			}
			i++
			if act == "set-dscp-transmit" {
				dscp, err = qosDSCPValue(t[i])
			} else if dscp, err = qosPrecValue(t[i]); err == nil {
				dscp *= 8
			}
			if err != nil {
				return nil, err
			}
		}
		switch opt {
		case "conform-action":
			p.Conform, p.ConformDSCP = act, dscp
		case "exceed-action":
			p.Exceed, p.ExceedDSCP = act, dscp
		case "violate-action":
			p.Violate, p.ViolateDSCP = act, dscp
		default:
			return nil, fmt.Errorf("unknown police option %q", opt)
		}
	}
	return p, p.validateRates()
}

func policeActionText(a string, dscp int) string {
	switch a {
	case "set-dscp-transmit":
		return a + " " + dscpName(dscp)
	case "set-prec-transmit":
		return a + " " + strconv.Itoa(dscp/8)
	case "":
		return "transmit"
	}
	return a
}

// policeLine is the policer as the configuration spells it.
func policeLine(p *QoSPolice) string {
	var b strings.Builder
	opt := func(format string, v uint64) {
		if v != 0 {
			fmt.Fprintf(&b, format, v)
		}
	}
	if p.PPS {
		fmt.Fprintf(&b, "police rate %d pps", p.CIR)
		opt(" burst %d packets", p.Bc)
		opt(" peak-rate %d pps", p.PIR)
		opt(" peak-burst %d packets", p.Be)
	} else {
		fmt.Fprintf(&b, "police cir %d", p.CIR)
		opt(" bc %d", p.Bc)
		opt(" pir %d", p.PIR)
		opt(" be %d", p.Be)
	}
	b.WriteString(" conform-action " + policeActionText(p.Conform, p.ConformDSCP))
	b.WriteString(" exceed-action " + policeActionText(p.exceedAction()))
	if p.Violate != "" {
		b.WriteString(" violate-action " + policeActionText(p.Violate, p.ViolateDSCP))
	}
	return b.String()
}

// policeNode is the "police" command of a class; its options come in any order.
func policeNode(apply func(b *iosB, t []string) error) *cliNode {
	options := func(numbers []*cliNode, ends []*cliNode) []*cliNode {
		opts := numbers
		for _, a := range []struct{ word, help string }{
			{"conform-action", "What to do with packets within the rate"},
			{"exceed-action", "What to do with packets above the rate"},
			{"violate-action", "What to do with packets above the peak rate or the excess burst (default: the exceed action)"},
		} {
			acts := []*cliNode{
				kw("transmit", "Send the packet"),
				kw("drop", "Drop the packet"),
				kw("set-dscp-transmit", "Set the DSCP and send the packet", qosValueNodes(true, apply)...),
				kw("set-prec-transmit", "Set the IP precedence and send the packet", qosValueNodes(false, apply)...),
			}
			ends = append(ends, acts[0], acts[1])
			for _, v := range acts[2:] {
				for _, n := range v.children {
					n.children = nil // one value, not a list
				}
				ends = append(ends, v.children...)
			}
			opts = append(opts, kw(a.word, a.help, acts...))
		}
		for _, n := range ends {
			n.set(apply)
			n.children = append(n.children, opts...)
		}
		return opts
	}
	bc, be := param("<1000-512000000>", "Bytes"), param("<1000-512000000>", "Bytes")
	pir := param("<8000-100000000000>", "Bits per second")
	bits := options([]*cliNode{
		kw("bc", "Committed burst", bc),
		kw("pir", "Peak information rate (two-rate policer, RFC 2698)", pir),
		kw("be", "Excess burst (peak burst with pir)", be),
	}, []*cliNode{bc, be, pir})
	burst, peakBurst := kw("packets", "In packets"), kw("packets", "In packets")
	peak := kw("pps", "Packets per second")
	pps := options([]*cliNode{
		kw("burst", "Committed burst", param("<1-20000000>", "Packets", burst)),
		kw("peak-rate", "Peak rate (two-rate policer)", param("<1-20000000>", "Packets per second", peak)),
		kw("peak-burst", "Excess burst (peak burst with peak-rate)", param("<1-20000000>", "Packets", peakBurst)),
	}, []*cliNode{burst, peak, peakBurst})
	rate := func() *cliNode {
		return param("<8000-100000000000>", "Committed information rate in bit/s", bits...).set(apply)
	}
	return kw("police", "Police the class's rate",
		kw("cir", "Committed information rate", rate()),
		kw("rate", "Police in packets per second",
			param("<1-20000000>", "Rate", kw("pps", "Packets per second", pps...).set(apply))),
		rate()).key(1)
}
