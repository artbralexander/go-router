//go:build ignore

// An RPKI cache for lab/aspa: it serves the records of a file over the RPKI-to-Router
// protocol, versions 0 to 2, and tells its routers when the file changes. It shares no
// code with the router; the PDU layouts are those of draft-ietf-sidrops-8210bis-31.
//
//	rtrd -listen :3323 -records /lab/records [-max-version 2] [-silent]
//
// The file has one record a line:
//
//	vrp 10.0.0.0/8 24 65001      prefix, maximum length, origin AS
//	aspa 65020 65001 65010       customer AS, its providers ("0": none)
//
// A query in a version above -max-version is answered with Error Report 4, or with
// -silent by closing the connection. Log lines name the version and serial of each query.
package main

import (
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const session = 4711

type cache struct {
	mu     sync.Mutex
	serial uint32
	sets   map[uint32][]string // the records of each serial
	conns  map[net.Conn]byte   // version agreed with each router
}

func num(s string) uint32 {
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		log.Fatalf("bad number %q", s)
	}
	return uint32(v)
}

func pdu(ver, typ byte, field uint16, body []byte) []byte {
	b := []byte{ver, typ, byte(field >> 8), byte(field), 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[4:], uint32(8+len(body)))
	return append(b, body...)
}

// encode is the PDU that announces or withdraws a record; nil if the version has none.
func encode(ver byte, record string, announce bool) []byte {
	f := strings.Fields(record)
	flag := byte(0)
	if announce {
		flag = 1
	}
	u32 := binary.BigEndian.AppendUint32
	switch f[0] {
	case "vrp":
		p := netip.MustParsePrefix(f[1])
		typ := byte(4)
		if p.Addr().Is6() {
			typ = 6
		}
		b := append([]byte{flag, byte(p.Bits()), byte(num(f[2])), 0}, p.Addr().AsSlice()...)
		return pdu(ver, typ, 0, u32(b, num(f[3])))
	case "aspa":
		if ver < 2 {
			return nil
		}
		b := u32(nil, num(f[1]))
		if announce { // a withdrawal names the customer only
			var ps []uint32
			for _, x := range f[2:] {
				ps = append(ps, num(x))
			}
			slices.Sort(ps)
			for _, x := range ps {
				b = u32(b, x)
			}
		}
		return pdu(ver, 11, uint16(flag)<<8, b)
	}
	log.Fatalf("bad record %q", record)
	return nil
}

func key(record string) string { // what a later announcement replaces
	if f := strings.Fields(record); f[0] == "aspa" {
		return "aspa " + f[1]
	}
	return record
}

// changes are the PDUs from one set of records to the next.
func changes(ver byte, from, to []string) (out []byte) {
	kept := map[string]bool{}
	for _, r := range to {
		kept[key(r)] = true
		if !slices.Contains(from, r) {
			out = append(out, encode(ver, r, true)...)
		}
	}
	for _, r := range from {
		if !kept[key(r)] {
			out = append(out, encode(ver, r, false)...)
		}
	}
	return out
}

func (c *cache) answer(q []byte) []byte {
	ver := q[0]
	var from []string
	if q[1] == 1 { // Serial Query
		have := binary.BigEndian.Uint32(q[8:])
		set, ok := c.sets[have]
		if !ok || binary.BigEndian.Uint16(q[2:]) != session {
			return pdu(ver, 8, 0, nil) // Cache Reset
		}
		from = set
	}
	out := pdu(ver, 3, session, nil)
	out = append(out, changes(ver, from, c.sets[c.serial])...)
	end := binary.BigEndian.AppendUint32(nil, c.serial)
	if ver > 0 {
		for _, t := range []uint32{60, 5, 600} { // refresh, retry, expire
			end = binary.BigEndian.AppendUint32(end, t)
		}
	}
	return append(out, pdu(ver, 7, session, end)...)
}

func (c *cache) serve(conn net.Conn, max byte, silent bool) {
	defer func() {
		conn.Close()
		c.mu.Lock()
		delete(c.conns, conn)
		c.mu.Unlock()
	}()
	for {
		h := make([]byte, 8)
		if _, err := io.ReadFull(conn, h); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(h[4:])
		if n < 8 || n > 65536 {
			return
		}
		q := append(h, make([]byte, n-8)...)
		if _, err := io.ReadFull(conn, q[8:]); err != nil {
			return
		}
		switch {
		case q[1] == 10:
			log.Printf("%s reports error %d", conn.RemoteAddr(), binary.BigEndian.Uint16(q[2:]))
			return
		case q[1] != 2 && (q[1] != 1 || len(q) != 12):
			log.Printf("%s sent an unexpected PDU % x", conn.RemoteAddr(), q)
			return
		case q[0] > max:
			log.Printf("query version %d refused, silent=%v", q[0], silent)
			if !silent {
				b := binary.BigEndian.AppendUint32(nil, uint32(len(q)))
				b = append(append(b, q...), 0, 0, 0, 0)
				conn.Write(pdu(max, 10, 4, b))
			}
			return
		}
		c.mu.Lock()
		c.conns[conn] = q[0]
		b := c.answer(q)
		log.Printf("query version %d type %d, serial now %d, %d bytes", q[0], q[1], c.serial, len(b))
		conn.Write(b)
		c.mu.Unlock()
	}
}

func read(file string) (out []string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" && l[0] != '#' {
			out = append(out, l)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func main() {
	listen := flag.String("listen", ":3323", "address")
	records := flag.String("records", "/lab/records", "file")
	max := flag.Int("max-version", 2, "highest RTR version")
	silent := flag.Bool("silent", false, "close instead of reporting an unsupported version")
	flag.Parse()
	c := &cache{serial: 1, sets: map[uint32][]string{1: read(*records)}, conns: map[net.Conn]byte{}}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("serving %d records, up to version %d", len(c.sets[1]), *max)
	go func() {
		for range time.Tick(300 * time.Millisecond) {
			set := read(*records)
			c.mu.Lock()
			if len(set) > 0 && !slices.Equal(set, c.sets[c.serial]) {
				c.serial++
				c.sets[c.serial] = set
				log.Printf("serial %d: %d records", c.serial, len(set))
				for conn, ver := range c.conns {
					conn.Write(pdu(ver, 0, session, binary.BigEndian.AppendUint32(nil, c.serial)))
				}
			}
			c.mu.Unlock()
		}
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go c.serve(conn, byte(*max), *silent)
	}
}
