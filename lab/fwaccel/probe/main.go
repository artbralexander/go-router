// probe is the traffic tool of the firewall acceleration lab (lab/fwaccel): reachability
// probes for the decision tests and the load generators of the benchmarks. Standard
// library only, like the router.
//
//	probe connect ADDR [-w 2s]            exit 0 if a TCP connection opens
//	probe udp-send ADDR [-n 1] [-size N]  send datagrams (N bytes of payload)
//	probe tcp-sink :PORT                  accept connections and discard what they send
//	probe push :PORT                      accept connections and send to them without end
//	probe pull ADDR -t 30s -i 500ms       read from ADDR, print bytes per interval
//	probe udp-echo :PORT                  echo datagrams
//	probe rtt ADDR [-n 1000]              UDP round trips of one connection: prints p50/p99 in
//	                                      microseconds; -gap 2ms waits between them, -mix N
//	                                      gives every second datagram N bytes
//	probe stream ADDR -t 5s               send over TCP for -t: prints Gbit/s
//	probe cps ADDR -t 5s                  connections opened and closed per second
//	probe flood ADDR -t 5s -size N        send UDP as fast as possible: prints packets/s
//	probe count :PORT -t 5s               count UDP datagrams received: prints packets/s
//	probe now                             the time in Unix milliseconds
//	probe ext6 [ADDR]:PORT [-hdr H]       a TCP SYN behind an IPv6 extension header: dst
//	                                      (destination options, default), hbh, rt0 or rt2
//	                                      (a routing header of type 0 or 2, segments left 0)
//	probe rawtcp4 ADDR:PORT -size N       an IPv4 TCP header cut to N bytes (raw socket)
//	probe tcp-echo :PORT                  accept connections and echo what they send
//	probe echo ADDR [-w 2s]               send "probe-echo" over TCP, exit 0 if it comes back
//	probe bcast ADDR [-w 2s]              send a UDP broadcast; exit 0 if anyone answers (prints who)
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "now" {
		fmt.Println(time.Now().UnixMilli()) // busybox date has no milliseconds
		return
	}
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: probe COMMAND ADDR [flags]")
		os.Exit(2)
	}
	cmd, addr := os.Args[1], os.Args[2]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	// durations also take plain seconds ("-w 1"), as ping and nc do
	dflag := func(name string, def time.Duration, help string) *time.Duration {
		d := def
		fs.Func(name, help, func(v string) error {
			if s, err := strconv.ParseFloat(v, 64); err == nil {
				d = time.Duration(s * float64(time.Second))
				return nil
			}
			x, err := time.ParseDuration(v)
			d = x
			return err
		})
		return &d
	}
	wait := dflag("w", 2*time.Second, "timeout")
	n := fs.Int("n", 1, "count")
	size := fs.Int("size", 18, "UDP payload bytes")
	dur := dflag("t", 5*time.Second, "duration")
	every := dflag("i", 500*time.Millisecond, "report interval")
	par := fs.Int("p", 4, "parallel senders")
	gap := dflag("gap", 0, "rtt: pause between round trips")
	mix := fs.Int("mix", 0, "rtt: bytes of every second datagram")
	lost := fs.Int("lost", 0, "rtt: give up after this many lost packets in a row (0: never)")
	hdr := fs.String("hdr", "dst", "IPv6 extension header: dst, hbh, rt0, rt2")
	fs.Parse(os.Args[3:])
	switch cmd {
	case "connect":
		c, err := net.DialTimeout("tcp", addr, *wait)
		if err != nil {
			fmt.Println("closed:", err)
			os.Exit(1)
		}
		c.Close()
		fmt.Println("open")
	case "tcp-echo":
		l, err := net.Listen("tcp", addr)
		check(err)
		for {
			c, err := l.Accept()
			check(err)
			go func() { io.Copy(c, c); c.Close() }()
		}
	case "echo":
		c, err := net.DialTimeout("tcp", addr, *wait)
		check(err)
		c.SetDeadline(time.Now().Add(*wait))
		_, err = c.Write([]byte("probe-echo"))
		check(err)
		buf := make([]byte, 10)
		_, err = io.ReadFull(c, buf)
		check(err)
		if string(buf) != "probe-echo" {
			fmt.Println("got", string(buf))
			os.Exit(1)
		}
		fmt.Println("echoed")
	case "bcast":
		lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
			var serr error
			rc.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1) })
			return serr
		}}
		pc, err := lc.ListenPacket(context.Background(), "udp4", ":0")
		check(err)
		to, err := net.ResolveUDPAddr("udp4", addr)
		check(err)
		_, err = pc.WriteTo([]byte("probe-bcast"), to)
		check(err)
		pc.SetReadDeadline(time.Now().Add(*wait))
		buf := make([]byte, 1500)
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			fmt.Println("no reply:", err)
			os.Exit(1)
		}
		fmt.Println("reply from", from)
	case "udp-send":
		c, err := net.Dial("udp", addr)
		check(err)
		for range *n {
			c.Write(make([]byte, *size))
		}
	case "tcp-sink", "push":
		l, err := net.Listen("tcp", addr)
		check(err)
		for {
			c, err := l.Accept()
			if err != nil {
				continue
			}
			go func() {
				defer c.Close()
				if cmd == "push" {
					buf := make([]byte, 64<<10)
					for {
						if _, err := c.Write(buf); err != nil {
							return
						}
					}
				}
				io.Copy(io.Discard, c)
			}()
		}
	case "pull":
		c, err := net.DialTimeout("tcp", addr, *wait)
		check(err)
		var got atomic.Int64
		go func() {
			buf := make([]byte, 64<<10)
			for {
				k, err := c.Read(buf)
				got.Add(int64(k))
				if err != nil {
					return
				}
			}
		}()
		end := time.Now().Add(*dur)
		for time.Now().Before(end) {
			time.Sleep(*every)
			fmt.Println(time.Now().UnixMilli(), got.Swap(0))
		}
	case "udp-echo":
		c, err := net.ListenPacket("udp", addr)
		check(err)
		buf := make([]byte, 65536)
		for {
			k, from, err := c.ReadFrom(buf)
			if err == nil {
				c.WriteTo(buf[:k], from)
			}
		}
	case "rtt":
		c, err := net.Dial("udp", addr)
		check(err)
		var rtts []time.Duration
		buf := make([]byte, 2048)
		row := 0
		for i := range *n {
			time.Sleep(*gap)
			k := *size
			if *mix > 0 && i%2 == 1 {
				k = *mix
			}
			start := time.Now()
			c.Write(make([]byte, k))
			c.SetReadDeadline(time.Now().Add(*wait))
			if _, err := c.Read(buf); err != nil {
				if row++; row == *lost { // a broken path: do not wait for every packet
					fmt.Printf("gave up: %d packets in a row lost, replies %d/%d\n", row, len(rtts), i+1)
					os.Exit(1)
				}
				continue
			}
			row = 0
			rtts = append(rtts, time.Since(start))
		}
		if len(rtts) == 0 {
			fmt.Println("no replies")
			os.Exit(1)
		}
		sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
		fmt.Printf("replies %d/%d p50 %d p99 %d\n", len(rtts), *n, rtts[len(rtts)/2].Microseconds(), rtts[len(rtts)*99/100].Microseconds())
	case "stream":
		var total atomic.Int64
		var wg sync.WaitGroup
		end := time.Now().Add(*dur)
		for range *par {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := net.DialTimeout("tcp", addr, *wait)
				if err != nil {
					return
				}
				defer c.Close()
				buf := make([]byte, 128<<10)
				for time.Now().Before(end) {
					k, err := c.Write(buf)
					total.Add(int64(k))
					if err != nil {
						return
					}
				}
			}()
		}
		wg.Wait()
		fmt.Printf("gbps %.3f\n", float64(total.Load())*8/dur.Seconds()/1e9)
	case "cps":
		var ok atomic.Int64
		var wg sync.WaitGroup
		end := time.Now().Add(*dur)
		for range *par {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(end) {
					c, err := net.DialTimeout("tcp", addr, *wait)
					if err == nil {
						if tc, isTCP := c.(*net.TCPConn); isTCP {
							tc.SetLinger(0) // RST: no TIME_WAIT exhaustion on the client
						}
						c.Close()
						ok.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		fmt.Printf("cps %.0f\n", float64(ok.Load())/dur.Seconds())
	case "flood":
		var sent atomic.Int64
		var wg sync.WaitGroup
		end := time.Now().Add(*dur)
		for range *par {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// a different source port per sender, so the flows spread over queues
				c, err := net.Dial("udp", addr)
				if err != nil {
					return
				}
				buf := make([]byte, *size)
				var k int64
				for {
					for range 256 {
						c.Write(buf)
					}
					k += 256
					if time.Now().After(end) {
						break
					}
				}
				sent.Add(k)
			}()
		}
		wg.Wait()
		fmt.Printf("pps %.0f\n", float64(sent.Load())/dur.Seconds())
	case "count":
		c, err := net.ListenPacket("udp", addr)
		check(err)
		var got atomic.Int64
		go func() {
			buf := make([]byte, 65536)
			for {
				if _, _, err := c.ReadFrom(buf); err == nil {
					got.Add(1)
				}
			}
		}()
		time.Sleep(*dur)
		fmt.Printf("pps %.0f\n", float64(got.Load())/dur.Seconds())
	case "ext6", "rawtcp4":
		host, port, err := net.SplitHostPort(addr)
		check(err)
		var p uint16
		fmt.Sscan(port, &p)
		tcp := make([]byte, 20)
		binary.BigEndian.PutUint16(tcp[0:], 40000)
		binary.BigEndian.PutUint16(tcp[2:], p)
		tcp[12], tcp[13] = 5<<4, 0x02                                             // SYN
		netw, payload := "ip6:60", append([]byte{6, 0, 1, 4, 0, 0, 0, 0}, tcp...) // next header TCP, PadN
		var hbh []byte
		switch *hdr {
		case "hbh":
			// the kernel writes the hop-by-hop header from the socket option
			netw, payload, hbh = "ip6:6", tcp, []byte{0, 0, 1, 4, 0, 0, 0, 0}
		case "rt0", "rt2":
			// next header TCP, length 0 (8 bytes), type, segments left 0, reserved
			netw, payload = "ip6:43", append([]byte{6, 0, map[string]byte{"rt0": 0, "rt2": 2}[*hdr], 0, 0, 0, 0, 0}, tcp...)
		}
		if cmd == "rawtcp4" {
			netw, payload = "ip4:6", tcp[:min(*size, len(tcp))]
		}
		c, err := net.ListenPacket(netw, "")
		check(err)
		if hbh != nil {
			rc, err := c.(*net.IPConn).SyscallConn()
			check(err)
			var serr error
			check(rc.Control(func(fd uintptr) {
				serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_HOPOPTS, string(hbh))
			}))
			check(serr)
		}
		for range *n {
			_, err = c.WriteTo(payload, &net.IPAddr{IP: net.ParseIP(host)})
			check(err)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command", cmd)
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
