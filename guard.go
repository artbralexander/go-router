package main

import (
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
)

// recoveredPanics counts panics turned into errors by the guards below.
var recoveredPanics atomic.Uint64

// recoverInput is deferred by functions that handle bytes from the network and hold no
// lock that is not released by defer: parsers, and per-request handlers. A panic there
// becomes an error (or the function's zero results), so one bad packet is dropped
// instead of ending the process. errp may be nil.
//
// Do not use it around code that unlocks a mutex without defer: the lock would stay
// held, and a hung router is worse than one the service manager restarts.
func recoverInput(what string, errp *error) {
	p := recover()
	if p == nil {
		return
	}
	recoveredPanics.Add(1)
	slog.Error("recovered from a panic, input dropped", "in", what, "panic", p, "stack", string(debug.Stack()))
	if errp != nil {
		*errp = fmt.Errorf("%s: internal error: %v", what, p)
	}
}
