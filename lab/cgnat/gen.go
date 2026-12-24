//go:build ignore

// Traffic for lab/cgnat: many subscribers from one namespace, servers that tell which
// source address they see, and a flow collector.
//
//	gen serve ADDR:PORT...                      TCP and UDP; answers with the client's address
//	gen many -base A -n N -k K -to ADDR:PORT    N subscribers, K UDP sockets each; -out FILE
//	gen check -seen FILE -blocks FILE           every source seen lies in its subscriber's block
//	gen hold -src A -to ADDR:PORT -status FILE  one TCP connection, a line every 100 ms
//	gen ask -src A:PORT -to ADDR:PORT,...       one UDP socket to several servers
//	gen wait -src A:PORT -to ADDR:PORT          the same, then prints what others send it
//	gen send -src A:PORT -to ADDR:PORT          one datagram; prints the answer or "no answer"
//	gen collect ADDR:PORT                       prints NetFlow v9 and IPFIX records
package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

func die(a ...any) { fmt.Println(a...); os.Exit(1) }

func must(err error) {
	if err != nil {
		die(err)
	}
}

func udp(src, to string) *net.UDPConn {
	l, err := net.ResolveUDPAddr("udp4", src)
	must(err)
	r, err := net.ResolveUDPAddr("udp4", to)
	must(err)
	c, err := net.DialUDP("udp4", l, r)
	must(err)
	return c
}

// ask sends until there is an answer.
func ask(c *net.UDPConn, limit time.Duration) (string, time.Duration) {
	start := time.Now()
	buf := make([]byte, 200)
	for time.Since(start) < limit {
		c.Write([]byte("?"))
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, err := c.Read(buf); err == nil {
			return string(buf[:n]), time.Since(start)
		}
	}
	return "", 0
}

func serve(addrs []string) {
	for _, a := range addrs {
		ua, err := net.ResolveUDPAddr("udp4", a)
		must(err)
		u, err := net.ListenUDP("udp4", ua)
		must(err)
		u.SetReadBuffer(8 << 20)
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := u.ReadFromUDPAddrPort(buf)
				if err != nil {
					continue
				}
				if n > 1000 { // a large datagram comes back whole
					u.WriteToUDPAddrPort(append([]byte(from.String()+" "), buf[:n]...), from)
				} else {
					u.WriteToUDPAddrPort([]byte(from.String()), from)
				}
			}
		}()
		l, err := net.Listen("tcp4", a)
		must(err)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					continue
				}
				go func() {
					defer c.Close()
					r := bufio.NewReader(c)
					for {
						if _, err := r.ReadString('\n'); err != nil {
							return
						}
						fmt.Fprintln(c, c.RemoteAddr())
					}
				}()
			}
		}()
	}
	select {}
}

func many(args []string) {
	f := flag.NewFlagSet("many", flag.ExitOnError)
	base, n, k := f.String("base", "", ""), f.Int("n", 1, ""), f.Int("k", 1, "")
	to, out, par, limit := f.String("to", "", ""), f.String("out", "", ""), f.Int("par", 1000, ""), f.Duration("limit", 5*time.Second, "")
	f.Parse(args)
	b := netip.MustParseAddr(*base).As4()
	first := binary.BigEndian.Uint32(b[:])
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan bool, *par)
	var lines []string
	var times []time.Duration
	owner, globals := map[string]string{}, map[string]bool{}
	answered, broken, clash := 0, 0, 0
	start := time.Now()
	for i := range *n {
		wg.Add(1)
		sem <- true
		go func() {
			defer func() { <-sem; wg.Done() }()
			var a [4]byte
			binary.BigEndian.PutUint32(a[:], first+uint32(i))
			in := netip.AddrFrom4(a).String()
			mine := ""
			var conns []*net.UDPConn
			for range *k {
				c := udp(in+":0", *to)
				conns = append(conns, c)
				seen, d := ask(c, *limit)
				if seen == "" {
					continue
				}
				g, _, _ := strings.Cut(seen, ":")
				mu.Lock()
				answered++
				times = append(times, d)
				lines = append(lines, in+" "+seen)
				globals[g] = true
				if mine != "" && g != mine {
					broken++
				}
				if o, had := owner[seen]; had && o != in {
					clash++
				}
				mine, owner[seen] = g, in
				mu.Unlock()
			}
			for _, c := range conns {
				c.Close()
			}
		}()
	}
	wg.Wait()
	total := time.Since(start)
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	q := func(p int) time.Duration {
		if len(times) == 0 {
			return 0
		}
		return times[(len(times)-1)*p/100].Round(100 * time.Microsecond)
	}
	fmt.Printf("answered=%d of=%d addresses=%d unpaired=%d clash=%d total=%s median=%s p99=%s max=%s\n", answered, *n**k, len(globals), broken, clash, total.Round(time.Millisecond), q(50), q(99), q(100))
	if *out != "" {
		must(os.WriteFile(*out, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	}
}

func check(args []string) {
	f := flag.NewFlagSet("check", flag.ExitOnError)
	seen, blocks := f.String("seen", "", ""), f.String("blocks", "", "")
	f.Parse(args)
	data, err := os.ReadFile(*blocks)
	must(err)
	var bs []struct {
		Inside, Global string
		First, Last    int
	}
	must(json.Unmarshal(data, &bs))
	text, err := os.ReadFile(*seen)
	must(err)
	n, bad := 0, 0
	for _, l := range strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(text)), " ", "=")) {
		in, s, _ := strings.Cut(l, "=")
		ap := netip.MustParseAddrPort(s)
		ok := false
		for _, b := range bs {
			ok = ok || b.Inside == in && b.Global == ap.Addr().String() && b.First <= int(ap.Port()) && int(ap.Port()) <= b.Last
		}
		if n++; !ok {
			if bad++; bad < 5 {
				fmt.Println("not in a block of its own:", l)
			}
		}
	}
	fmt.Printf("%d connections, %d outside their subscriber's blocks\n", n, bad)
	if bad > 0 || n == 0 {
		os.Exit(1)
	}
}

func hold(args []string) {
	f := flag.NewFlagSet("hold", flag.ExitOnError)
	src, to, status := f.String("src", "", ""), f.String("to", "", ""), f.String("status", "", "")
	f.Parse(args)
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(*src)}, Timeout: 10 * time.Second}
	c, err := d.Dial("tcp4", *to)
	must(err)
	r := bufio.NewReader(c)
	last, gap, n := time.Now(), time.Duration(0), 0
	for {
		fmt.Fprintln(c, "x")
		c.SetReadDeadline(time.Now().Add(30 * time.Second))
		s, err := r.ReadString('\n')
		state := "alive"
		if err != nil {
			state = "dead: " + err.Error()
		} else {
			n++
			gap = max(gap, time.Since(last))
			last = time.Now()
		}
		os.WriteFile(*status+".new", []byte(fmt.Sprintf("%s echoes=%d maxgap=%d seen=%s\n", state, n, gap.Milliseconds(), strings.TrimSpace(s))), 0o644)
		os.Rename(*status+".new", *status)
		if err != nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// open is a UDP socket that may talk to several hosts.
func open(src string) *net.UDPConn {
	l, err := net.ResolveUDPAddr("udp4", src)
	must(err)
	c, err := net.ListenUDP("udp4", l)
	must(err)
	return c
}

func askAll(c *net.UDPConn, to string) {
	buf := make([]byte, 65536)
	for _, t := range strings.Split(to, ",") {
		dst := netip.MustParseAddrPort(t)
		got := "no answer"
		for i := 0; i < 10 && got == "no answer"; i++ {
			c.WriteToUDPAddrPort([]byte("?"), dst)
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			if n, from, err := c.ReadFromUDPAddrPort(buf); err == nil && from == dst {
				got = string(buf[:n])
			}
		}
		fmt.Println(got)
	}
}

func collect(addr string) {
	c := open(addr)
	be := binary.BigEndian
	buf := make([]byte, 65536)
	type field struct{ ie, n int }
	tmpl := map[uint16][]field{}
	for {
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			continue
		}
		b := buf[:n]
		v := be.Uint16(b)
		body := b[20:]
		if v == 10 {
			body = b[16:]
		}
		for len(body) >= 4 {
			id, l := be.Uint16(body), int(be.Uint16(body[2:]))
			set := body[4:l]
			body = body[l:]
			if id < 256 {
				for len(set) >= 4 {
					t, k := be.Uint16(set), int(be.Uint16(set[2:]))
					var fs []field
					for i := range k {
						fs = append(fs, field{int(be.Uint16(set[4+4*i:])), int(be.Uint16(set[6+4*i:]))})
					}
					tmpl[t] = fs
					set = set[4+4*k:]
				}
				continue
			}
			size := 0
			for _, f := range tmpl[id] {
				size += f.n
			}
			for size > 0 && len(set) >= size {
				line := fmt.Sprintf("v%d", v)
				for _, f := range tmpl[id] {
					x := set[:f.n]
					set = set[f.n:]
					switch {
					case f.ie == 8 || f.ie == 225 || f.ie == 12:
						line += fmt.Sprintf(" %d=%s", f.ie, netip.AddrFrom4([4]byte(x)))
					case f.ie == 323:
					default:
						var u uint64
						for _, y := range x {
							u = u<<8 | uint64(y)
						}
						line += fmt.Sprintf(" %d=%d", f.ie, u)
					}
				}
				fmt.Println(line)
			}
		}
	}
}

func main() {
	args := os.Args[2:]
	src, to := "", ""
	pair := func() {
		f := flag.NewFlagSet("", flag.ExitOnError)
		f.StringVar(&src, "src", "", "")
		f.StringVar(&to, "to", "", "")
		f.Parse(args)
	}
	switch os.Args[1] {
	case "serve":
		serve(args)
	case "many":
		many(args)
	case "check":
		check(args)
	case "hold":
		hold(args)
	case "ask":
		pair()
		askAll(open(src), to)
	case "wait":
		pair()
		c := open(src)
		askAll(c, to)
		buf := make([]byte, 65536)
		c.SetReadDeadline(time.Now().Add(20 * time.Second))
		for {
			_, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			fmt.Println("from", from)
			c.WriteToUDPAddrPort([]byte("hello"), from)
		}
	case "send":
		pair()
		c := open(src)
		c.WriteToUDPAddrPort([]byte("!"), netip.MustParseAddrPort(to))
		buf := make([]byte, 65536)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if n, from, err := c.ReadFromUDPAddrPort(buf); err == nil {
			fmt.Println(string(buf[:n]), "from", from)
		} else {
			fmt.Println("no answer")
			os.Exit(1)
		}
	case "collect":
		collect(args[0])
	default:
		die("unknown command")
	}
}
