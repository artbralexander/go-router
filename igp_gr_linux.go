package main

import "syscall"

// igpKernelRoutes lists the routes of an IGP that an earlier process left in the
// table (igp_gr.go).
func igpKernelRoutes(table uint32) func(proto string) ([]grKey, error) {
	return func(proto string) ([]grKey, error) { return igpRoutesIn(table, proto) }
}

func igpRoutesIn(table uint32, proto string) ([]grKey, error) {
	num, family := igpKernelProto(proto)
	nl, err := newNLSock()
	if err != nil {
		return nil, err
	}
	defer nl.Close()
	msgs, err := nl.dump(syscall.RTM_GETROUTE, []byte{family, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	if err != nil {
		return nil, err
	}
	seen := map[grKey]bool{}
	var out []grKey
	for _, m := range msgs {
		if m.Header.Type != syscall.RTM_NEWROUTE {
			continue
		}
		if k, ok := parseIGPRoute(m.Data, num, family, table); ok && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

// igpKernelDeleter deletes stale routes of an IGP, one netlink socket per route (a
// sweep deletes few).
func igpKernelDeleter(proto string) func(grKey) error {
	return func(k grKey) error {
		nl, err := newNLSock()
		if err != nil {
			return err
		}
		defer nl.Close()
		return nl.request(syscall.RTM_DELROUTE, 0, igpDeleteMsg(proto, k))
	}
}
