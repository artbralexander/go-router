package main

import "syscall"

// grKernelRoutes lists the BGP routes an earlier process left in tables
// (bgp_grrestart.go).
func grKernelRoutes(tables []uint32) ([]grKey, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	// struct rtmsg, AF_UNSPEC: every family
	msgs, err := nl.dump(syscall.RTM_GETROUTE, make([]byte, 12))
	if err != nil {
		return nil, err
	}
	seen := map[grKey]bool{}
	var out []grKey
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if k, ok := parseGRRoute(m.Data, tables); ok && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

// grKernelDeleter deletes stale BGP routes through one netlink socket.
func grKernelDeleter() (func(grKey) error, func()) {
	nl, err := newNLSock()
	if err != nil {
		return func(grKey) error { return err }, func() {}
	}
	return func(k grKey) error { return nl.request(syscall.RTM_DELROUTE, 0, grDeleteMsg(k)) }, func() { nl.Close() }
}
