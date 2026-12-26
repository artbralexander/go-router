package main

import (
	"io"
	"sync"
	"time"
)

// The kernel answers questions about devices, and takes orders that change routes, labels or
// memberships, under one lock (RTNL). Whoever else holds it, in any network namespace, makes
// them wait: a container that is created, a driver that resets its card. That takes from
// milliseconds to many seconds. A protocol must not wait with it: its hellos and keepalives
// would be late, and the neighbors would take it for dead.
//
// So the protocols do not ask and order themselves. The question or the order runs in a
// goroutine of its own. While the kernel is quick, which is nearly always, the caller gets the
// result as if it had asked itself. When it is not there within lateGrace, the caller goes on:
// with the last known answer (late), or with the order in a queue (lateWriter).

// lateGrace is how long a protocol waits for an answer before it goes on without it.
const lateGrace = 20 * time.Millisecond

// lateFresh is how long an answer that came too late is as good as a new one.
const lateFresh = time.Second

// late has the answers to questions that may take long.
type late[K comparable, V any] struct {
	mu   sync.Mutex
	m    map[K]*lateFact[V]
	slow int           // questions that are out for longer than the grace: nobody waits meanwhile
	wait time.Duration // instead of lateGrace; for tests that have a clock of their own
}

type lateFact[V any] struct {
	v      V
	known  bool      // there was an answer
	fresh  bool      // nobody has had it yet
	at     time.Time // when it came
	asking bool
	slow   bool    // counted in late.slow
	drop   func(V) // nobody wants the answer any more: it goes here
}

// ask returns the answer f gives to question k: a new one if it is there at once, else the last
// one, and the new one the next time. known is false while there was none. The answer is shared:
// a pointer in it must not be written through.
func (l *late[K, V]) ask(k K, f func() V) (v V, known bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e := l.m[k]; e != nil && e.fresh && time.Since(e.at) > lateFresh {
		e.fresh = false // somebody who asks once an hour must not get the answer of an hour ago
	}
	e := l.put(k, f)
	if !e.asking {
		e.fresh = false
	}
	return e.v, e.known
}

// take is ask for an answer that has one owner, such as an open socket: it is handed out once.
func (l *late[K, V]) take(k K, f func() V) (v V, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.put(k, f)
	if e.asking {
		return v, false
	}
	delete(l.m, k)
	return e.v, true
}

// put starts a question unless it is out already or its answer is waiting, and waits for a
// quick kernel. l.mu is held, and free during the wait.
func (l *late[K, V]) put(k K, f func() V) *lateFact[V] {
	e := l.m[k]
	if e == nil {
		if l.m == nil {
			l.m = map[K]*lateFact[V]{}
		}
		e = &lateFact[V]{}
		l.m[k] = e
	}
	e.drop = nil // wanted again
	if e.asking || e.fresh {
		return e
	}
	e.asking = true
	done := make(chan struct{})
	go func() {
		v := f()
		l.mu.Lock()
		e.v, e.known, e.fresh, e.asking, e.at = v, true, true, false, time.Now()
		if e.slow {
			e.slow = false
			l.slow--
		}
		drop := e.drop
		if drop != nil && l.m[k] == e {
			delete(l.m, k)
		}
		l.mu.Unlock()
		close(done)
		if drop != nil {
			drop(v)
		}
	}()
	if l.slow == 0 {
		wait := l.wait
		l.mu.Unlock()
		lateWaitFor(done, wait)
		l.mu.Lock()
	}
	if e.asking && !e.slow {
		e.slow = true
		l.slow++
	}
	return e
}

// learn puts in an answer that came some other way. One that is still to come is older.
func (l *late[K, V]) learn(k K, v V) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[K]*lateFact[V]{}
	}
	l.m[k] = &lateFact[V]{v: v, known: true}
}

// forget ends the questions that keep does not accept; the answers of take that nobody took,
// also those still to come, go to drop.
func (l *late[K, V]) forget(keep func(K) bool, drop func(V)) {
	l.mu.Lock()
	var gone []V
	for k, e := range l.m {
		switch {
		case keep != nil && keep(k):
		case e.asking:
			e.drop = drop
		default:
			gone = append(gone, e.v)
			delete(l.m, k)
		}
	}
	l.mu.Unlock()
	for _, v := range gone {
		drop(v)
	}
}

// waiting reports whether answers are out or have not been fetched: worth asking again soon.
func (l *late[K, V]) waiting() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.m {
		if e.asking || e.fresh {
			return true
		}
	}
	return false
}

// lateWait waits for done, at most lateGrace. It waits in steps: when the machine is busy and
// this process did not run for a while, that is one step, and not the kernel's fault.
func lateWait(done <-chan struct{}) bool { return lateWaitFor(done, 0) }

func lateWaitFor(done <-chan struct{}, grace time.Duration) bool {
	const steps = 10
	if grace == 0 {
		grace = lateGrace
	}
	select {
	case <-done:
		return true
	default:
	}
	t := time.NewTimer(grace / steps)
	defer t.Stop()
	for i := 1; ; i++ {
		select {
		case <-done:
			return true
		case <-t.C:
			if i == steps {
				return false
			}
			t.Reset(grace / steps)
		}
	}
}

// lateDo runs f, and returns while it still runs when it takes long.
func lateDo(f func()) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	lateWait(done)
}

// lateClose closes a socket. Its multicast memberships end with it, for which the kernel needs
// the lock.
func lateClose(c io.Closer) { lateDo(func() { _ = c.Close() }) }

// lateBudget is how long the orders of one writer may keep their callers waiting in a second:
// a kernel that takes a little too long for each of a thousand routes is slow as well.
const lateBudget = 50 * time.Millisecond

// lateWaits is how many orders of a bulk writer wait for their result in a second. Handing an
// order over and waiting for it costs about as much as the order itself: for the many of a full
// table, or of a link that failed, the caller goes on, and works while the kernel does.
const lateWaits = 32

// lateAhead is how many urgent orders go before one that is not, while both wait: what is urgent
// must not keep the rest waiting for ever.
const lateAhead = 16

// lateWriter carries out orders to the kernel, those about one thing (a route, a label) in the
// order they were given. What waits is bounded by the number of things, not of orders: one that
// sets something takes the place of those about it that have not begun.
type lateWriter[K comparable] struct {
	mu      sync.Mutex
	queue   []K // the things with orders, without the one being worked on
	first   []K // the same, for things whose first waiting order was urgent
	ahead   int // how many of first have gone before those of queue
	ops     map[K][]*lateOp
	busy    bool // a goroutine works on the queue
	running bool // it is carrying out an order, or telling of its end
	seq     uint64
	n       int // orders that have not ended
	flushes []*lateFlush
	spent   time.Duration // what callers have waited since window
	waits   int           // how many of them there were
	window  time.Time
	bulk    bool           // thousands of orders may come at once: see lateWaits
	wait    time.Duration  // instead of lateGrace, and without a budget; for tests that have a clock of their own
	refused map[K]struct{} // the last order was to set something, and failed after its caller had gone on
	// after is told of an order that ended after its caller had gone on. No lock is held. It may
	// give orders, but not flush.
	after func(k K, sets bool, err error)
}

type lateOp struct {
	run     func() error
	seq     uint64
	sets    bool // it replaces whatever is there, so orders before it need not be carried out
	urgent  bool
	started bool
	late    bool          // the caller has gone on
	done    chan struct{} // nil: nobody waits
	err     error
}

// lateFlush waits for the n orders up to seq that have not ended.
type lateFlush struct {
	seq  uint64
	n    int
	done chan struct{}
}

// do carries out an order. When the kernel is slow, or there are many orders, it returns nil
// before that is done; pending and after tell about it.
func (w *lateWriter[K]) do(k K, sets bool, run func() error) error {
	return w.order(k, sets, false, run)
}

// order is do; an urgent order goes before those about other things that are not. About one
// thing the order never changes: when k has its place in the queue already, it keeps that.
func (w *lateWriter[K]) order(k K, sets, urgent bool, run func() error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.seq++
	op := &lateOp{run: run, sets: sets, urgent: urgent, seq: w.seq}
	if w.ops == nil {
		w.ops = map[K][]*lateOp{}
	}
	delete(w.refused, k)
	old := w.ops[k]
	w.n++
	if len(old) == 0 {
		w.enqueue(k, urgent)
	} else if sets { // only what is under way stays before it
		keep := 0
		if old[0].started {
			keep = 1
		}
		for i, o := range old[keep:] {
			if i == 0 {
				op.seq = o.seq // whoever waits for that one waits for this one now
				w.n--
			} else {
				w.ended(o.seq)
			}
			if o.done != nil {
				close(o.done)
			}
		}
		old = old[:keep:keep]
	}
	w.ops[k] = append(old, op)
	behind := w.running || len(w.queue)+len(w.first) > 1 || len(w.ops[k]) > 1
	now := time.Now()
	if now.Sub(w.window) > time.Second {
		w.window, w.spent, w.waits = now, 0, 0
	}
	wait := w.wait
	stay := !behind && (w.spent < lateBudget && (!w.bulk || w.waits < lateWaits) || wait > 0)
	if stay {
		w.waits++
		op.done = make(chan struct{})
	}
	if !w.busy {
		w.busy = true
		go w.work()
	}
	if stay {
		w.mu.Unlock()
		lateWaitFor(op.done, wait)
		w.mu.Lock()
		if d := time.Since(now); d > time.Millisecond {
			w.spent += d
		}
		select {
		case <-op.done:
			return op.err
		default:
		}
	}
	op.late = true
	return nil
}

func (w *lateWriter[K]) enqueue(k K, urgent bool) {
	if urgent {
		w.first = append(w.first, k)
	} else {
		w.queue = append(w.queue, k)
	}
}

// next takes the thing whose turn it is. One of the queues has one.
func (w *lateWriter[K]) next() K {
	q := &w.queue
	if len(w.first) > 0 && (len(w.queue) == 0 || w.ahead < lateAhead) {
		q = &w.first
		w.ahead++
	} else {
		w.ahead = 0
	}
	k := (*q)[0]
	if *q = (*q)[1:]; len(*q) == 0 {
		*q = nil // let go of the array
	}
	return k
}

func (w *lateWriter[K]) work() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(w.queue)+len(w.first) > 0 {
		k := w.next()
		// Orders that come during its turn wait for the next one: a route that changes all the
		// time must not keep the others waiting.
		for turn := w.seq; ; {
			more := w.one(k)
			if !more {
				break
			}
			if op := w.ops[k][0]; op.seq > turn {
				w.enqueue(k, op.urgent)
				break
			}
		}
	}
	w.busy = false
}

// one carries out the first order about k, and reports whether there are more. If not, k is in
// the queue again when somebody has given a new one since. w.mu is held, and free meanwhile.
func (w *lateWriter[K]) one(k K) (more bool) {
	op := w.ops[k][0]
	op.started, w.running = true, true
	w.mu.Unlock()
	err := op.run()
	w.mu.Lock()
	op.err = err
	if rest := w.ops[k][1:]; len(rest) > 0 {
		w.ops[k], more = rest, true
	} else {
		delete(w.ops, k)
		if op.late && op.sets && err != nil {
			if w.refused == nil {
				w.refused = map[K]struct{}{}
			}
			w.refused[k] = struct{}{}
		}
	}
	if op.done != nil {
		close(op.done)
	}
	if op.late && w.after != nil {
		w.mu.Unlock()
		w.after(k, op.sets, err)
		w.mu.Lock()
	}
	w.running = false
	w.ended(op.seq)
	return more
}

// ended counts an order that is over. Caller holds mu.
func (w *lateWriter[K]) ended(seq uint64) {
	w.n--
	keep := w.flushes[:0]
	for _, f := range w.flushes {
		if seq <= f.seq {
			f.n--
		}
		if f.n == 0 {
			close(f.done)
		} else {
			keep = append(keep, f)
		}
	}
	clear(w.flushes[len(keep):])
	w.flushes = keep
}

// pending reports whether an order about k is still to be carried out.
func (w *lateWriter[K]) pending(k K) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ops[k]) > 0
}

// behind counts the orders about k that are still to be carried out.
func (w *lateWriter[K]) behind(k K) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.ops[k])
}

// takeRefused reports, once, whether the last order set k and failed after its caller had gone on.
func (w *lateWriter[K]) takeRefused(k K) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, bad := w.refused[k]
	delete(w.refused, k)
	return bad
}

// allRefused lists, once, the keys for which takeRefused would say yes.
func (w *lateWriter[K]) allRefused() []K {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []K
	for k := range w.refused {
		out = append(out, k)
	}
	w.refused = nil
	return out
}

// flushed is closed when every order given until now has been carried out, or one that took its
// place, and after has been told. It does not wait for orders that come later.
func (w *lateWriter[K]) flushed() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	f := &lateFlush{seq: w.seq, n: w.n, done: make(chan struct{})}
	if f.n == 0 {
		close(f.done)
	} else {
		w.flushes = append(w.flushes, f)
	}
	return f.done
}

// flush waits for flushed. The caller must hold no lock that after takes.
func (w *lateWriter[K]) flush() { <-w.flushed() }
