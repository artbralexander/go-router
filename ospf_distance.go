package main

// Per-route-type OSPF distances: "distance ospf intra-area N inter-area N
// external N" (OSPFv2 and OSPFv3). A type left out keeps "distance N", or 110.

import "fmt"

type OSPFDistance struct {
	IntraArea int `json:"intra_area,omitempty"`
	InterArea int `json:"inter_area,omitempty"`
	External  int `json:"external,omitempty"`
}

// routeDistance is the distance of an intra-area, inter-area or external route.
func (o *IGPOptions) routeDistance(intra, inter bool) uint8 {
	if d := o.DistanceOSPF; d != nil {
		v := d.External
		switch {
		case intra:
			v = d.IntraArea
		case inter:
			v = d.InterArea
		}
		if v > 0 {
			return uint8(v)
		}
	}
	return o.distance()
}

func (d *OSPFDistance) validate() error {
	if d == nil {
		return nil
	}
	if d.IntraArea == 0 && d.InterArea == 0 && d.External == 0 {
		return fmt.Errorf("distance ospf: name at least one route type")
	}
	for _, v := range []int{d.IntraArea, d.InterArea, d.External} {
		if v < 0 || v > 255 {
			return fmt.Errorf("distance ospf: distance must be 1-255")
		}
	}
	return nil
}

var ospfDistanceWords = []struct{ word, help string }{
	{"intra-area", "Intra-area routes"}, {"inter-area", "Inter-area routes"}, {"external", "External routes"}}

// ospfDistanceGrammar is "ospf ..." under "distance": the types in IOS order, each optional.
func ospfDistanceGrammar(opts func(b *iosB) *IGPOptions) *cliNode {
	apply := func(b *iosB, t []string) error {
		d := &OSPFDistance{}
		for i := 2; i+1 < len(t); i += 2 {
			v := atoi(t[i+1])
			switch t[i] {
			case "intra-area":
				d.IntraArea = v
			case "inter-area":
				d.InterArea = v
			case "external":
				d.External = v
			}
		}
		opts(b).DistanceOSPF = d
		return nil
	}
	var from func(i int) []*cliNode
	from = func(i int) []*cliNode {
		var out []*cliNode
		for j := i; j < len(ospfDistanceWords); j++ {
			w := ospfDistanceWords[j]
			out = append(out, kw(w.word, w.help, param("<1-255>", "Distance", from(j+1)...).set(apply)))
		}
		return out
	}
	return kw("ospf", "OSPF distance per route type", from(0)...)
}

func renderOSPFDistance(w func(depth int, f string, a ...any), d *OSPFDistance) {
	if d == nil {
		return
	}
	l := "distance ospf"
	for _, x := range []struct {
		word string
		v    int
	}{{"intra-area", d.IntraArea}, {"inter-area", d.InterArea}, {"external", d.External}} {
		if x.v != 0 {
			l += fmt.Sprintf(" %s %d", x.word, x.v)
		}
	}
	w(1, "%s", l)
}
