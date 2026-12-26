package main

import (
	"errors"
	"math/rand"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stall is a kernel whose lock somebody else holds: wait returns when stick has not been called,
// or after release.
type stall struct {
	mu    sync.Mutex
	ch    chan struct{}
	asked atomic.Int32 // how often somebody had to wait
}

func (s *stall) stick() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch == nil {
		s.ch = make(chan struct{})
	}
}

func (s *stall) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ch != nil {
		close(s.ch)
		s.ch = nil
	}
}

func (s *stall) wait() {
	s.mu.Lock()
	ch := s.ch
	s.mu.Unlock()
	if ch != nil {
		s.asked.Add(1)
		<-ch
	}
}

// newStall is released when the test ends, so that the routers can stop.
func newStall(t *testing.T) *stall {
	s := &stall{}
	t.Cleanup(s.release)
	return s
}

func TestLateAnswers(t *testing.T) {
	k := newStall(t)
	var n atomic.Int32
	f := func() int32 { k.wait(); return n.Add(1) }
	var l late[string, int32]
	if v, ok := l.ask("a", f); v != 1 || !ok {
		t.Fatalf("a quick kernel: %d %v", v, ok)
	}
	k.stick()
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if v, ok := l.ask("a", f); v != 1 || !ok {
			t.Fatalf("a stuck kernel: %d %v, want the last answer", v, ok)
		}
		if _, ok := l.ask("b", f); ok {
			t.Fatal("an answer nobody gave")
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("2000 questions took %v", d)
	}
	eventually(t, 10*time.Second, "both questions asked", func() bool { return k.asked.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	if a := k.asked.Load(); a != 2 {
		t.Errorf("the stuck kernel was asked %d times for two questions", a)
	}
	k.release()
	eventually(t, 10*time.Second, "the late answer", func() bool { v, _ := l.ask("a", f); return v > 1 })
	l.learn("a", 100)
	k.stick()
	if v, _ := l.ask("a", f); v != 100 {
		t.Errorf("%d, want what was learned", v)
	}
	l.learn("a", 200) // the answer on its way is older than this
	k.release()
	time.Sleep(50 * time.Millisecond)
	k.stick()
	if v, _ := l.ask("a", f); v != 200 {
		t.Errorf("%d, want what was learned last", v)
	}
}

// An answer that came too late is for whoever asks again soon, not for the next one who asks.
func TestLateAnswerAges(t *testing.T) {
	k := newStall(t)
	var n atomic.Int32
	f := func() int32 { k.wait(); return n.Add(1) }
	l := late[string, int32]{}
	k.stick()
	if _, ok := l.ask("a", f); ok {
		t.Fatal("an answer from a stuck kernel")
	}
	k.release()
	eventually(t, 10*time.Second, "the late answer", l.answered)
	time.Sleep(lateFresh + 50*time.Millisecond)
	l.wait = time.Minute
	if v, ok := l.ask("a", f); v != 2 || !ok {
		t.Errorf("%d %v, want what the kernel says now", v, ok)
	}
}

// answered: every question has its answer.
func (l *late[K, V]) answered() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.slow == 0
}

// What take opened has one owner; what nobody fetches is closed, also when it comes later.
func TestLateTake(t *testing.T) {
	k := newStall(t)
	var l late[string, int]
	var opened, closed atomic.Int32
	open := func() int { k.wait(); return int(opened.Add(1)) }
	drop := func(int) { closed.Add(1) }
	if v, ok := l.take("a", open); v != 1 || !ok {
		t.Fatalf("%d %v", v, ok)
	}
	k.stick()
	if _, ok := l.take("a", open); ok {
		t.Fatal("a socket from a stuck kernel")
	}
	l.forget(nil, drop)
	k.release()
	eventually(t, 10*time.Second, "the unwanted socket closed", func() bool { return closed.Load() == 1 })
	k.stick()
	l.take("b", open)
	k.release()
	l.forget(func(k string) bool { return k == "b" }, drop)
	got := 0
	eventually(t, 10*time.Second, "the late socket", func() bool { v, ok := l.take("b", open); got = v; return ok })
	if got != 3 {
		t.Errorf("socket %d, want the one that was opened meanwhile", got)
	}
	if opened.Load() != 3 || closed.Load() != 1 {
		t.Errorf("opened %d, closed %d", opened.Load(), closed.Load())
	}
}

func TestLateWriter(t *testing.T) {
	k := newStall(t)
	var mu sync.Mutex
	var did []string
	var w lateWriter[string]
	type end struct {
		k   string
		err error
	}
	ends := make(chan end, 100)
	w.after = func(k string, _ bool, err error) { ends <- end{k, err} }
	order := func(key string, sets bool, what string, err error) error {
		return w.do(key, sets, func() error {
			k.wait()
			mu.Lock()
			defer mu.Unlock()
			did = append(did, what)
			return err
		})
	}
	bad := errors.New("no")
	if err := order("a", true, "a1", bad); err != bad {
		t.Fatalf("a quick kernel: %v", err)
	}
	if len(w.allRefused()) != 0 || len(ends) != 0 {
		t.Error("told twice")
	}
	k.stick()
	start := time.Now()
	for i := 0; i < 1000; i++ {
		order("a", true, "a2", nil)
	}
	order("a", false, "a3", nil)
	order("a", true, "a4", nil) // a2 is under way, a3 has not begun
	order("b", true, "b1", bad)
	order("c", true, "c1", bad)
	order("c", false, "c2", nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("1000 orders took %v", d)
	}
	if !w.pending("a") || !w.pending("b") {
		t.Error("not pending")
	}
	k.release()
	w.flush()
	mu.Lock()
	defer mu.Unlock()
	want := []string{"a1", "a2", "b1", "c1", "c2", "a4"} // a4 came during the turn of a
	if len(did) != len(want) {
		t.Fatalf("carried out %v, want %v", did, want)
	}
	for i := range want {
		if did[i] != want[i] {
			t.Fatalf("carried out %v, want %v", did, want)
		}
	}
	if w.pending("a") || !w.takeRefused("b") || w.takeRefused("b") || w.takeRefused("c") {
		t.Error("b, and only b, was refused in the end")
	}
	if len(ends) != 5 {
		t.Errorf("%d late ends reported, want 5", len(ends))
	}
}

// What is urgent goes first, but not for ever, and never past an earlier order about the same thing.
func TestLateWriterUrgent(t *testing.T) {
	k := newStall(t)
	var w lateWriter[int]
	var did []int // only the writer's goroutine appends
	order := func(key int, urgent bool, what int) {
		_ = w.order(key, true, urgent, func() error { k.wait(); did = append(did, what); return nil })
	}
	k.stick()
	order(0, false, 0) // under way
	for i := 1; i <= 100; i++ {
		order(i, false, i)
	}
	order(100, true, 1000) // has its place already
	for i := 201; i <= 200+2*lateAhead; i++ {
		order(i, true, i)
	}
	k.release()
	w.flush()
	var want []int
	want = append(want, 0)
	for i := 0; i < lateAhead; i++ {
		want = append(want, 201+i)
	}
	want = append(want, 1)
	for i := lateAhead; i < 2*lateAhead; i++ {
		want = append(want, 201+i)
	}
	for i := 2; i < 100; i++ {
		want = append(want, i)
	}
	if want = append(want, 1000); !slices.Equal(did, want) {
		t.Errorf("carried out %v\nwant        %v", did, want)
	}
}

// stuckTC cannot tell what is attached to a port.
type stuckTC struct {
	tcBackend
	k *stall
}

func (s stuckTC) Attached(prog int, port string) bool {
	s.k.wait()
	return s.tcBackend.Attached(prog, port)
}

// Whatever is ordered while the kernel comes and goes: the orders about one thing are carried
// out in the order they were given, the last one always, only as many wait as there are things,
// and nobody waits for ever for a thing that keeps changing.
func TestLateWriterChurn(t *testing.T) {
	const keys = 20
	rng := rand.New(rand.NewSource(1))
	k := newStall(t)
	var w lateWriter[int]
	var mu sync.Mutex
	var given, last [keys]int
	did := [keys][]int{}
	n := 0
	order := func(key int, sets bool) {
		n++
		id := n
		mu.Lock()
		given[key] = id
		mu.Unlock()
		_ = w.order(key, sets, rng.Intn(3) == 0, func() error {
			k.wait()
			mu.Lock()
			defer mu.Unlock()
			did[key] = append(did[key], id)
			return nil
		})
	}
	for i := 0; i < 20000; i++ {
		switch rng.Intn(400) {
		case 0:
			k.stick()
		case 1, 2:
			k.release()
		}
		// as the RIB does it: a route is removed once
		if key := rng.Intn(keys); rng.Intn(3) > 0 {
			order(key, true)
			last[key] = 1
		} else if last[key] == 1 {
			order(key, false)
			last[key] = 0
		}
		w.mu.Lock()
		if w.n > 3*keys { // one under way, one that sets, one that deletes
			t.Fatalf("%d orders wait about %d things", w.n, keys)
		}
		w.mu.Unlock()
	}
	k.release()
	w.flush()
	for key := range did {
		if !slices.IsSorted(did[key]) {
			t.Fatalf("thing %d: out of order", key)
		}
		if l := did[key]; len(l) == 0 || l[len(l)-1] != given[key] {
			t.Fatalf("thing %d: the last order was not carried out", key)
		}
	}
	w.mu.Lock()
	if w.n != 0 || len(w.ops) != 0 || len(w.flushes) != 0 {
		t.Errorf("left: %d orders, %d things, %d who wait", w.n, len(w.ops), len(w.flushes))
	}
	w.mu.Unlock()

	// one thing changes for as long as the test runs, and each order takes a while
	stop, stopped := make(chan struct{}), make(chan struct{})
	slow := func() error { time.Sleep(3 * time.Millisecond); return nil }
	for i := 0; i < 50; i++ {
		_ = w.do(0, true, slow)
	}
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				_ = w.do(0, true, slow)
				time.Sleep(100 * time.Microsecond)
			}
		}
	}()
	var other atomic.Bool
	_ = w.do(1, true, func() error { other.Store(true); return nil })
	select {
	case <-w.flushed():
	case <-time.After(10 * time.Second):
		t.Error("flush waits for orders given after it")
	}
	if !other.Load() {
		t.Error("the other thing's order was not carried out")
	}
	close(stop)
	<-stopped
	w.flush()
}
