package main

// The kernel side of policy routing (pbr.go): nft(8) for the marking table and
// ip(8) for the rules and the policy tables.

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

type pbrKernel struct{}

func newPBRBackend() pbrBackend { return pbrKernel{} }

func pbrIP(v6 bool, args ...string) (string, error) {
	fam := "-4"
	if v6 {
		fam = "-6"
	}
	out, err := exec.Command("ip", append([]string{fam}, args...)...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("ip %s %s: %s", fam, strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (pbrKernel) Load(script string) error { return applyFirewall(script) }

func (pbrKernel) AddRule(r pbrRule) error {
	_, err := pbrIP(r.V6, append([]string{"rule", "add"}, pbrRuleArgs(r)...)...)
	return err
}

func (pbrKernel) DelRule(r pbrRule) error {
	_, err := pbrIP(r.V6, append([]string{"rule", "del"}, pbrRuleArgs(r)...)...)
	return err
}

func (pbrKernel) Rules() ([]pbrRule, error) {
	var out []pbrRule
	for _, v6 := range []bool{false, true} {
		s, err := pbrIP(v6, "-j", "rule", "show")
		if err != nil {
			return nil, err
		}
		rs, err := parsePBRRules(s, v6)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

func (pbrKernel) SetRoute(r pbrRoute) error {
	args := []string{"route", "replace", "default"}
	if r.Via.IsValid() {
		args = append(args, "via", r.Via.String())
	}
	args = append(args, "dev", r.Dev, "table", strconv.FormatUint(uint64(r.Table), 10))
	if !r.V6 {
		args = append(args, ipMTUArgs(r.Dev)...)
	}
	_, err := pbrIP(r.V6, args...)
	return err
}

func (pbrKernel) ClearTable(v6 bool, table uint32) error {
	out, err := pbrIP(v6, "route", "flush", "table", strconv.FormatUint(uint64(table), 10))
	if err != nil && (strings.Contains(out, "does not exist") || strings.Contains(out, "No such")) {
		return nil
	}
	return err
}

func (pbrKernel) Counters() (map[string][2]uint64, error) {
	out, err := exec.Command("nft", nftListArgs("list", "table", "inet", pbrNftTable)...).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "No such file") {
			return map[string][2]uint64{}, nil
		}
		return nil, fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return parsePBRCounters(string(out)), nil
}
