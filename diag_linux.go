package main

// Linux socket options of the diagnostic probes (diag_icmp.go).

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	ipMTUDiscover     = 10 // IP_MTU_DISCOVER
	ipv6MTUDiscover   = 23 // IPV6_MTU_DISCOVER
	ipPMTUDiscDont    = 0  // fragment as needed
	ipPMTUDiscProbe   = 3  // set DF, ignore the path MTU: an oversized probe fails with EMSGSIZE
	ipv6TClass        = 67 // IPV6_TCLASS
	ipv6UnicastHops   = 16 // IPV6_UNICAST_HOPS
	ipv6RecvErrOption = 25 // IPV6_RECVERR
)

// diagControl applies o to a probe socket before it is bound.
func diagControl(o diagSockOpts) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = diagSetOpts(int(fd), o) })
		if err != nil {
			return err
		}
		return serr
	}
}

func diagSetOpts(fd int, o diagSockOpts) error {
	if o.Device != "" {
		if err := syscall.BindToDevice(fd, o.Device); err != nil {
			return syscall.ENODEV
		}
	}
	if o.TTL > 0 {
		if err := setTTL(fd, o.V6, o.TTL); err != nil {
			return err
		}
	}
	pmtu := ipPMTUDiscDont
	if o.DF {
		pmtu = ipPMTUDiscProbe
	}
	if o.V6 {
		if o.TOS > 0 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6TClass, o.TOS); err != nil {
				return err
			}
		}
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6MTUDiscover, pmtu)
	}
	if o.TOS > 0 {
		if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TOS, o.TOS); err != nil {
			return err
		}
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, ipMTUDiscover, pmtu)
}

func setTTL(fd int, v6 bool, ttl int) error {
	if v6 {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, ipv6UnicastHops, ttl)
	}
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
}

// diagSetTTL changes the TTL (hop limit) of an open probe socket.
func diagSetTTL(rc syscall.RawConn, v6 bool, ttl int) error {
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = setTTL(int(fd), v6, ttl) }); err != nil {
		return err
	}
	return serr
}

// kernelRouteGet asks the kernel how it forwards r.Dst: the resolved route, then the
// route that matched (prefix, protocol, metric).
func kernelRouteGet(r routeGetReq, l *FwdLookup) error {
	s, err := newNLSock()
	if err != nil {
		return err
	}
	defer s.Close()
	b, err := s.query(syscall.RTM_GETROUTE, routeGetMsg(r))
	if err != nil {
		return err
	}
	if err := parseRouteGet(b, l, ifNameOf); err != nil {
		return err
	}
	r.FibMatch = true
	if b, err = s.query(syscall.RTM_GETROUTE, routeGetMsg(r)); err == nil {
		var m FwdLookup
		if parseRouteGet(b, &m, ifNameOf) == nil {
			l.Prefix, l.Proto, l.Metric = m.Prefix, m.Proto, m.Metric
		}
	}
	return nil
}

// kernelSockets dumps the TCP and UDP sockets of every family with sock_diag and
// names the process that holds each.
func kernelSockets() ([]SocketEntry, error) {
	s, err := newNLSockProto(4) // NETLINK_SOCK_DIAG
	if err != nil {
		return nil, err
	}
	defer s.Close()
	var out []SocketEntry
	for _, q := range [][2]byte{{syscall.AF_INET, 6}, {syscall.AF_INET6, 6}, {syscall.AF_INET, 17}, {syscall.AF_INET6, 17}} {
		msgs, err := s.dump(20, inetDiagReq(q[0], q[1])) // SOCK_DIAG_BY_FAMILY
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if e, ok := parseInetDiag(m.Data, q[1]); ok {
				out = append(out, e)
			}
		}
	}
	procs := socketOwners()
	for i := range out {
		if out[i].ifindex > 0 {
			out[i].Device = ifNameOf(out[i].ifindex)
		}
		if p, ok := procs[out[i].Inode]; ok {
			out[i].Process, out[i].PID = p.name, p.pid
		}
	}
	return out, nil
}

type sockOwner struct {
	name string
	pid  int
}

// socketOwners maps socket inodes to the processes that hold them.
func socketOwners() map[uint32]sockOwner {
	out := map[uint32]sockOwner{}
	dirs, _ := filepath.Glob("/proc/[0-9]*/fd")
	for _, d := range dirs {
		pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(d)))
		fds, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		name := ""
		for _, f := range fds {
			l, err := os.Readlink(filepath.Join(d, f.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(l, "socket:["), "]"), 10, 32)
			if err != nil {
				continue
			}
			if name == "" {
				b, _ := os.ReadFile(filepath.Join(filepath.Dir(d), "comm"))
				name = strings.TrimSpace(string(b))
			}
			out[uint32(ino)] = sockOwner{name, pid}
		}
	}
	return out
}
