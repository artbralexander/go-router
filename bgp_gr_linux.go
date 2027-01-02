package main

import "syscall"

// grKernelRoutes lists the BGP routes an earlier process left in tables
// (bgp_grrestart.go), and what they lead to.
func grKernelRoutes(tables []uint32) ([]grKey, map[grKey]*grOld, error) {
	nl, err := newNLSock()
	if err != nil {
		return nil, nil, err
	}
	defer nl.Close()
	// struct rtmsg, AF_UNSPEC: every family
	msgs, err := nl.dump(syscall.RTM_GETROUTE, make([]byte, 12))
	if err != nil {
		return nil, nil, err
	}
	seen := map[grKey]*grOld{}
	var out []grKey
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if k, ok := parseGRRoute(m.Data, tables); ok {
			o := parseGROld(m.Data)
			if was := seen[k]; was != nil { // one message for each path
				was.labels, was.sids = append(was.labels, o.labels...), append(was.sids, o.sids...)
				continue
			}
			seen[k] = o
			out = append(out, k)
		}
	}
	return out, seen, nil
}

// grKernelDeleter deletes stale BGP routes through one netlink socket.
func grKernelDeleter() (func(grKey) error, func()) {
	nl, err := newNLSock()
	if err != nil {
		return func(grKey) error { return err }, func() {}
	}
	return func(k grKey) error { return nl.request(syscall.RTM_DELROUTE, 0, grDeleteMsg(k)) }, func() { nl.Close() }
}
