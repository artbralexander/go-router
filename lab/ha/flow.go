//go:build ignore

// Long-lived TCP and UDP flows for lab/ha: the client sends a counter every
// 100 ms over TCP and UDP and the server echoes it, so that both directions
// cross the routers. Each side writes its view to a status file every 100 ms:
// whether the TCP connection is still alive (or how it ended), the longest time
// without an echo, the local and remote addresses the server saw.
//
//	flow server -tcp :5000 -udp :6000 -status /tmp/srv
//	flow client -tcp 203.0.113.100:5000 -udp 203.0.113.100:6000 -status /tmp/c1
//	flow probe -tcp 10.1.0.10:7000   (exit 0 if a connection opens within 2 s)
//	flow listen -tcp :7000           (accept and hold connections)
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type status struct {
	TCPAlive    bool   `json:"tcp_alive"`
	TCPError    string `json:"tcp_error,omitempty"`
	TCPEchoes   int    `json:"tcp_echoes"`
	TCPMaxGapMS int64  `json:"tcp_max_gap_ms"`
	UDPEchoes   int    `json:"udp_echoes"`
	UDPMaxGapMS int64  `json:"udp_max_gap_ms"`
	Local       string `json:"local,omitempty"`
	// server side: the peers it saw, per protocol
	TCPPeers []string `json:"tcp_peers,omitempty"`
	UDPPeers []string `json:"udp_peers,omitempty"`
}

var (
	mu sync.Mutex
	st status
)

func writer(path string) {
	for {
		mu.Lock()
		b, _ := json.Marshal(st)
		mu.Unlock()
		_ = os.WriteFile(path+".tmp", b, 0o644)
		_ = os.Rename(path+".tmp", path)
		time.Sleep(100 * time.Millisecond)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "flow server|client|probe|listen ...")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	tcp := fs.String("tcp", "", "TCP address")
	udp := fs.String("udp", "", "UDP address")
	path := fs.String("status", "/tmp/flow", "status file")
	fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "server":
		go writer(*path)
		server(*tcp, *udp)
	case "client":
		go writer(*path)
		client(*tcp, *udp)
	case "probe":
		c, err := net.DialTimeout("tcp", *tcp, 2*time.Second)
		if err != nil {
			os.Exit(1)
		}
		c.Close()
	case "listen":
		l, err := net.Listen("tcp", *tcp)
		if err != nil {
			panic(err)
		}
		for {
			c, err := l.Accept()
			if err == nil {
				go func() { buf := make([]byte, 100); c.Read(buf) }()
			}
		}
	}
}

func addPeer(list *[]string, p string) {
	for _, x := range *list {
		if x == p {
			return
		}
	}
	*list = append(*list, p)
}

func server(tcpAddr, udpAddr string) {
	if udpAddr != "" {
		pc, err := net.ListenPacket("udp", udpAddr)
		if err != nil {
			panic(err)
		}
		go func() {
			buf := make([]byte, 1500)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				mu.Lock()
				addPeer(&st.UDPPeers, from.String())
				st.UDPEchoes++
				mu.Unlock()
				pc.WriteTo(buf[:n], from)
			}
		}()
	}
	l, err := net.Listen("tcp", tcpAddr)
	if err != nil {
		panic(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		mu.Lock()
		addPeer(&st.TCPPeers, c.RemoteAddr().String())
		mu.Unlock()
		go func() {
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					c.Close()
					return
				}
				c.Write([]byte(line))
			}
		}()
	}
}

func client(tcpAddr, udpAddr string) {
	c, err := net.DialTimeout("tcp", tcpAddr, 3*time.Second)
	if err != nil {
		mu.Lock()
		st.TCPError = err.Error()
		mu.Unlock()
		select {}
	}
	mu.Lock()
	st.TCPAlive, st.Local = true, c.LocalAddr().String()
	mu.Unlock()
	echo := func(kind string, read func([]byte) (int, error)) {
		last := time.Now()
		buf := make([]byte, 1500)
		for {
			n, err := read(buf)
			now := time.Now()
			mu.Lock()
			if err != nil {
				if kind == "tcp" {
					st.TCPAlive, st.TCPError = false, err.Error()
					mu.Unlock()
					return
				}
				mu.Unlock()
				continue
			}
			gap := now.Sub(last).Milliseconds()
			last = now
			if kind == "tcp" {
				st.TCPEchoes += strings.Count(string(buf[:n]), "\n")
				st.TCPMaxGapMS = max(st.TCPMaxGapMS, gap)
			} else {
				st.UDPEchoes++
				st.UDPMaxGapMS = max(st.UDPMaxGapMS, gap)
			}
			mu.Unlock()
		}
	}
	go echo("tcp", c.Read)
	var u net.Conn
	if udpAddr != "" {
		// a fixed local port: the NAT binding is the only thing that may change
		u, err = net.Dial("udp", udpAddr)
		if err != nil {
			panic(err)
		}
		go echo("udp", func(b []byte) (int, error) {
			u.SetReadDeadline(time.Now().Add(time.Minute))
			return u.Read(b)
		})
	}
	for i := 0; ; i++ {
		msg := []byte(strconv.Itoa(i) + "\n")
		if _, err := c.Write(msg); err != nil {
			mu.Lock()
			st.TCPAlive, st.TCPError = false, err.Error()
			mu.Unlock()
		}
		if u != nil {
			u.Write(msg)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
