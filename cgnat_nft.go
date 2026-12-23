package main

// What carrier-grade NAT (cgnat_run.go) asks of nftables, apart from the netlink socket.

import (
	"encoding/binary"
	"os/exec"
	"strings"
)

type cgnKernel struct{}

func (cgnKernel) objects() ([]nftObject, error) {
	cmd := exec.Command("nft", "-j", "-t", "list", "table", "ip", cgnTable)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if strings.Contains(stderr.String(), "No such file") {
			return nil, nil
		}
		return nil, fibHint(err)
	}
	objs, err := parseNftObjects(out)
	if objs == nil {
		objs = []nftObject{} // an empty table
	}
	return objs, err
}

func (cgnKernel) load(script string) error      { return applyFirewall(script) }
func (cgnKernel) elements(ops []nftSetOp) error { return nftSetApply(ops) }
func (cgnKernel) dump() ([]CTEntry, error)      { return conntrackDump("ipv4") }

const nftMsgGetSetElem = nfnlSubsysNFT<<8 | 13

// parseNftKeys reads the keys from the attributes of a NFT_MSG_NEWSETELEM message.
func parseNftKeys(b []byte) [][]byte {
	var out [][]byte
	each := func(b []byte, want uint16, f func(v []byte)) {
		for len(b) >= 4 {
			n, typ := int(binary.NativeEndian.Uint16(b)), binary.NativeEndian.Uint16(b[2:])&^nlaNested
			if n < 4 || n > len(b) {
				return
			}
			if typ == want {
				f(b[4:n])
			}
			b = b[min((n+3)&^3, len(b)):]
		}
	}
	each(b, nftaElemListElements, func(list []byte) {
		each(list, nftaListElem, func(e []byte) {
			each(e, nftaElemKey, func(k []byte) {
				each(k, nftaDataValue, func(v []byte) { out = append(out, append([]byte(nil), v...)) })
			})
		})
	})
	return out
}

// cgnCountersFn reads the counters of the table's rules; tests replace it.
var cgnCountersFn = func(into map[string]uint64) error {
	// -t: without the elements, of which there may be a million
	b, err := exec.Command("nft", "-j", "-t", "list", "table", "ip", cgnTable).Output()
	if err != nil {
		return nil // there is no such table
	}
	return parseNftCounters(b, into)
}
