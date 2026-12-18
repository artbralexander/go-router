//go:build ignore

// A NetFlow v9 / IPFIX collector for lab/monitoring.sh: it prints one line per
// data record. Run: go run lab/monitoring/collector.go -listen :2055
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
)

type field struct{ ie, length uint16 }

func main() {
	listen := flag.String("listen", ":2055", "UDP address")
	flag.Parse()
	c, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	templates := map[uint32][]field{}
	buf := make([]byte, 65536)
	be := binary.BigEndian
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil || n < 20 {
			continue
		}
		b := buf[:n]
		ver := be.Uint16(b)
		var body []byte
		var domain uint32
		switch ver {
		case 9:
			domain, body = be.Uint32(b[16:]), b[20:]
		case 10:
			domain, body = be.Uint32(b[12:]), b[16:min(int(be.Uint16(b[2:])), n)]
		default:
			continue
		}
		for len(body) >= 4 {
			id, l := be.Uint16(body), int(be.Uint16(body[2:]))
			if l < 4 || l > len(body) {
				break
			}
			set := body[4:l]
			body = body[l:]
			if id == 0 || id == 2 {
				for len(set) >= 4 {
					tid, cnt := be.Uint16(set), int(be.Uint16(set[2:]))
					set = set[4:]
					if len(set) < 4*cnt {
						break
					}
					var fs []field
					for i := 0; i < cnt; i++ {
						fs = append(fs, field{be.Uint16(set[4*i:]), be.Uint16(set[4*i+2:])})
					}
					set = set[4*cnt:]
					templates[domain<<16|uint32(tid)] = fs
					fmt.Printf("template version=%d id=%d fields=%d\n", ver, tid, cnt)
				}
				continue
			}
			fs, ok := templates[domain<<16|uint32(id)]
			if !ok || id < 256 {
				continue
			}
			rl := 0
			for _, f := range fs {
				rl += int(f.length)
			}
			for rl > 0 && len(set) >= rl {
				rec := map[uint16][]byte{}
				off := 0
				for _, f := range fs {
					rec[f.ie] = set[off : off+int(f.length)]
					off += int(f.length)
				}
				set = set[rl:]
				num := func(ie uint16) uint64 {
					var v uint64
					for _, x := range rec[ie] {
						v = v<<8 | uint64(x)
					}
					return v
				}
				addr := func(a, b uint16) string {
					if v := rec[a]; len(v) == 4 {
						return netip.AddrFrom4([4]byte(v)).String()
					}
					if v := rec[b]; len(v) == 16 {
						return netip.AddrFrom16([16]byte(v)).String()
					}
					return "-"
				}
				fmt.Printf("flow version=%d src=%s dst=%s proto=%d sport=%d dport=%d in=%d out=%d bytes=%d packets=%d\n",
					ver, addr(8, 27), addr(12, 28), num(4), num(7), num(11), num(10), num(14), num(1), num(2))
			}
		}
	}
}
