package main

import "time"

// The system clock may be set at any moment, by NTP, PTP or an operator. A time.Time from
// time.Now has a second reading that does not jump, and the difference of two such times uses
// it; UnixNano loses it. What has to keep a time as a number for a while (atomics, map keys)
// therefore counts from the start of the process.

var processStart = time.Now()

// sinceStart is t as nanoseconds since the process started, not touched by a step of the clock.
func sinceStart(t time.Time) int64 { return int64(t.Sub(processStart)) }
