package main

import "slices"

// The configuration mode of the wave B tunnels (cli_scope.go): VXLAN and GENEVE
// interfaces take their own lines and the layer 2 ones; an Ethernet over GRE tunnel
// takes the tunnel lines and the layer 2 ones; no other interface takes "vxlan",
// "geneve", "keepalive" or "ip nhrp".
func init() {
	waveB := []string{"vxlan", "geneve", "keepalive", "ip nhrp"}
	for kind, words := range notInterface {
		switch kind {
		case "tunnel":
			notInterface[kind] = append(words, "vxlan", "geneve")
		default:
			notInterface[kind] = append(words, waveB...)
		}
	}
	other := slices.Concat(pppoeWords, []string{"wireguard", "encapsulation", "xconnect", "channel-group", "keepalive", "ip nhrp"})
	for kind, words := range notInterface { // pvlan.go: on VLAN interfaces only
		if kind != "vlan" {
			notInterface[kind] = append(words, "private-vlan")
		}
	}
	other = append(other, "private-vlan", "cdp", "udld", "ethernet")
	notInterface["VXLAN"] = slices.Concat(other, []string{"tunnel", "geneve"})
	notInterface["GENEVE"] = slices.Concat(other, []string{"tunnel", "vxlan"})
	notInterface["Ethernet tunnel"] = slices.Concat(other, []string{"vxlan", "geneve"})
}
