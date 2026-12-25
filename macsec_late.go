package main

// A MACsec port says every two seconds that it is there, and is taken for gone after six: the
// link is not secure any more, and nothing passes. So the runtime does not wait for what the
// kernel tells about ports, classifiers and counters (late.go). It does wait when a new key goes
// into the kernel: the other end must not use one that is not there.

type macsecLate struct {
	links    late[string, dot1xLink]
	attached late[tcAttachment, bool]
	states   late[macsecStateKey, macsecStateNow]
	ipw      lateWriter[struct{}] // macsecRuntime.ip belongs to it
}

// macsecStateKey names a device that a port made: its counters begin again with each.
type macsecStateKey struct {
	port string
	made int
}

type macsecStateNow struct {
	st macsecDevState
	ok bool
}

// state is what the port's device counted. Callers must not change it.
func (p *macsecPortRT) state() (macsecDevState, bool) {
	k, dev := macsecStateKey{p.name, p.made}, p.dev
	l := &p.rt.late.states
	l.forget(func(o macsecStateKey) bool { return o.port != p.name || o == k }, func(macsecStateNow) {})
	s, _ := l.ask(k, func() (s macsecStateNow) {
		s.st, s.ok = dev.State()
		return s
	})
	return s.st, s.ok
}

// lateTC is a tcBackend whose Attached does not keep the caller waiting: a program counts as
// attached until the kernel says that it is not.
type lateTC struct {
	tcBackend
	at *late[tcAttachment, bool]
}

type tcAttachment struct {
	prog  int
	port  string
	index int
}

func (l lateTC) Attached(prog int, port string) bool {
	there, ok := l.at.ask(tcAttachment{prog, port, l.Index(port)}, func() bool { return l.tcBackend.Attached(prog, port) })
	return there || !ok
}

func (l lateTC) Attach(prog int, port string) error {
	k := tcAttachment{prog, port, l.Index(port)}
	err := l.tcBackend.Attach(prog, port)
	if err == nil {
		l.at.learn(k, true)
	}
	return err
}

func (l lateTC) Detach(prog int, port string) {
	l.at.forget(func(k tcAttachment) bool { return k.prog != prog || k.port != port }, func(bool) {})
	l.tcBackend.Detach(prog, port)
}
