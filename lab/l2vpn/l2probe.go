//go:build ignore

// l2probe sends and counts test traffic across an L2VPN (Linux only):
//
//	l2probe send IFACE DSTMAC ETHERTYPE COUNT SIZE [VLAN]  raw frames (SIZE: frame length without FCS)
//	l2probe recv IFACE ETHERTYPE SECONDS                    count raw frames of a type; prints sizes and sources
//	l2probe tcp-server PORT                                 sink; prints bytes per connection
//	l2probe tcp-client HOST:PORT SECONDS                    send for SECONDS, print Mbit/s
//	l2probe udp-server PORT SECONDS                         count datagrams
//	l2probe udp-client HOST:PORT COUNT SIZE                 send COUNT datagrams of SIZE
//
// Build: GOOS=linux go build -o l2probe lab/l2vpn/l2probe.go
package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "l2probe:", err)
		os.Exit(1)
	}
}

func atoi(s string) int {
	v, err := strconv.ParseInt(s, 0, 64)
	must(err)
	return int(v)
}

func packetSocket(iface string, proto uint16) (int, *net.Interface) {
	ifi, err := net.InterfaceByName(iface)
	must(err)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(proto)))
	must(err)
	must(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index}))
	return fd, ifi
}

func main() {
	a := os.Args[1:]
	if len(a) == 0 {
		fmt.Fprintln(os.Stderr, "usage: see the comment at the top of l2probe.go")
		os.Exit(2)
	}
	switch a[0] {
	case "send":
		fd, ifi := packetSocket(a[1], 0)
		dst, err := net.ParseMAC(a[2])
		must(err)
		typ, n, size := uint16(atoi(a[3])), atoi(a[4]), atoi(a[5])
		f := append(append([]byte(nil), dst...), ifi.HardwareAddr...)
		if len(a) > 6 {
			f = binary.BigEndian.AppendUint16(f, 0x8100)
			f = binary.BigEndian.AppendUint16(f, uint16(atoi(a[6])))
		}
		f = binary.BigEndian.AppendUint16(f, typ)
		for len(f) < size {
			f = append(f, byte(len(f)))
		}
		to := &syscall.SockaddrLinklayer{Ifindex: ifi.Index, Halen: 6}
		copy(to.Addr[:], dst)
		for i := 0; i < n; i++ {
			binary.BigEndian.PutUint32(f[len(f)-4:], uint32(i))
			must(syscall.Sendto(fd, f, 0, to))
		}
		fmt.Printf("sent %d frames of %d bytes, type 0x%04x, to %s\n", n, len(f), typ, dst)
	case "recv":
		typ := uint16(atoi(a[2]))
		fd, _ := packetSocket(a[1], typ)
		tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
		must(syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv))
		end := time.Now().Add(time.Duration(atoi(a[3])) * time.Second)
		buf := make([]byte, 65536)
		count, sizes, srcs := 0, map[int]int{}, map[string]int{}
		for time.Now().Before(end) {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil || n < 14 {
				continue
			}
			count++
			sizes[n]++
			srcs[net.HardwareAddr(buf[6:12]).String()+" -> "+net.HardwareAddr(buf[0:6]).String()]++
		}
		fmt.Printf("received %d frames of type 0x%04x; sizes %v; %v\n", count, typ, sizes, srcs)
	case "tcp-server":
		l, err := net.Listen("tcp", ":"+a[1])
		must(err)
		for {
			c, err := l.Accept()
			must(err)
			go func() {
				t := time.Now()
				n, _ := io.Copy(io.Discard, c)
				d := time.Since(t).Seconds()
				fmt.Printf("tcp %s: %d bytes in %.1fs, %.1f Mbit/s\n", c.RemoteAddr(), n, d, float64(n)*8/d/1e6)
				c.Close()
			}()
		}
	case "tcp-client":
		c, err := net.Dial("tcp", a[1])
		must(err)
		buf := make([]byte, 128<<10)
		t, end := time.Now(), time.Now().Add(time.Duration(atoi(a[2]))*time.Second)
		var n int64
		for time.Now().Before(end) {
			w, err := c.Write(buf)
			must(err)
			n += int64(w)
		}
		c.Close()
		d := time.Since(t).Seconds()
		fmt.Printf("tcp sent %d bytes in %.1fs, %.1f Mbit/s\n", n, d, float64(n)*8/d/1e6)
	case "udp-server":
		c, err := net.ListenPacket("udp", ":"+a[1])
		must(err)
		must(c.SetReadDeadline(time.Now().Add(time.Duration(atoi(a[2])) * time.Second)))
		buf := make([]byte, 65536)
		count, bytes := 0, 0
		for {
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				break
			}
			count++
			bytes += n
		}
		fmt.Printf("udp received %d datagrams, %d bytes\n", count, bytes)
	case "udp-client":
		c, err := net.Dial("udp", a[1])
		must(err)
		n, size := atoi(a[2]), atoi(a[3])
		buf := make([]byte, size)
		t := time.Now()
		for i := 0; i < n; i++ {
			binary.BigEndian.PutUint32(buf, uint32(i))
			_, err := c.Write(buf)
			must(err)
		}
		d := time.Since(t).Seconds()
		fmt.Printf("udp sent %d datagrams of %d bytes in %.2fs, %.1f Mbit/s offered\n", n, size, d, float64(n*size)*8/d/1e6)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", a[0])
		os.Exit(2)
	}
}
