package retry

import (
	"testing"
	"time"
)

// An instant, a day and the documented 30s pause.
const (
	epochSeconds = 1_800_000_000
	day          = 24 * time.Hour
	pause        = 30 * time.Second
)

// epoch is the instant the tests start their pauses at.
func epoch() time.Time { return time.Unix(epochSeconds, 0) }

func TestBackoffWaiting(t *testing.T) {
	t.Parallel()
	var b Backoff
	if b.Waiting(epoch()) {
		t.Fatal("zero Backoff Waiting = true, want false")
	}
	b.Hold(epoch())
	for at, want := range map[time.Duration]bool{
		-day:             true,
		-time.Nanosecond: true,
		0:                false,
		time.Nanosecond:  false,
		day:              false,
	} {
		if got := b.Waiting(epoch().Add(at)); got != want {
			t.Errorf("Waiting(%v after the end of the pause) = %t, want %t", at, got, want)
		}
	}
}

func TestBackoffEnded(t *testing.T) {
	t.Parallel()
	var b Backoff
	if b.Ended(epoch()) {
		t.Fatal("zero Backoff Ended = true, want false: it holds no pause")
	}
	b.Hold(epoch())
	for at, want := range map[time.Duration]bool{-time.Nanosecond: false, 0: true, day: true} {
		if got := b.Ended(epoch().Add(at)); got != want {
			t.Errorf("Ended(%v after the end of the pause) = %t, want %t", at, got, want)
		}
	}
}

// TestBackoffHold moves the end of the pause to the given instant, later or earlier.
func TestBackoffHold(t *testing.T) {
	t.Parallel()
	var b Backoff
	for _, end := range []time.Duration{day, time.Minute} {
		b.Hold(epoch().Add(end))
		before, at := b.Waiting(epoch().Add(end-time.Nanosecond)), b.Waiting(epoch().Add(end))
		if !before || at {
			t.Fatalf("after Hold(+%v) Waiting = %t just before it and %t at it, want true and false", end, before, at)
		}
	}
}

func TestBackoffReset(t *testing.T) {
	t.Parallel()
	var b Backoff
	b.Hold(epoch().Add(pause))
	b.Reset()
	if waiting, ended := b.Waiting(epoch()), b.Ended(epoch().Add(day)); waiting || ended {
		t.Fatalf("after Reset Waiting = %t and Ended = %t, want both false: no pause is left", waiting, ended)
	}
}

// TestBackoffClaim claims at instants inside and past each pause: a claim past
// the end of the pause starts one of 30s, any other leaves the pause as it is.
func TestBackoffClaim(t *testing.T) {
	t.Parallel()
	var b Backoff
	for i, st := range []struct{ at, end time.Duration }{
		{0, pause}, {0, pause}, {pause - time.Nanosecond, pause}, {pause, 2 * pause},
		{2*pause - time.Nanosecond, 2 * pause}, {2 * pause, 2*pause + pause},
	} {
		b.Claim(epoch().Add(st.at))
		last, ended := b.Waiting(epoch().Add(st.end-time.Nanosecond)), b.Waiting(epoch().Add(st.end))
		if !last || ended {
			t.Fatalf("step %d: after Claim(+%v), Waiting(+%v - 1ns) = %t and Waiting(+%v) = %t; want true, then false",
				i, st.at, st.end, last, st.end, ended)
		}
	}
	var failed Backoff
	failed.Hold(epoch().Add(pause))
	failed.Claim(epoch().Add(pause - time.Nanosecond))
	if got := failed.Waiting(epoch().Add(pause)); got {
		t.Fatalf("Claim during the pause of a failure, then Waiting(end of that pause) = %t, want false", got)
	}
	failed.Claim(epoch().Add(pause))
	last, ended := failed.Waiting(epoch().Add(2*pause-time.Nanosecond)), failed.Waiting(epoch().Add(2*pause))
	if !last || ended {
		t.Fatalf("Claim at the end of the pause of a failure, then Waiting just before and at 30s later = %t, %t; "+
			"want true, then false", last, ended)
	}
}

// TestBackoffClaimAfterConcurrentHold replays a claim whose load a failure follows
// before its swap: the claim starts no pause, and the pause of the failure stays.
func TestBackoffClaimAfterConcurrentHold(t *testing.T) {
	t.Parallel()
	var b Backoff
	loaded := b.until.Load()
	b.Hold(epoch().Add(time.Second + pause))
	b.claimAfter(loaded, epoch())
	if kept, ended := b.Waiting(epoch().Add(pause)), b.Waiting(epoch().Add(time.Second+pause)); !kept || ended {
		t.Fatalf("Waiting at the end of the claim's pause and of the failure's = %t, %t; want true, then false: "+
			"the pause of the failure", kept, ended)
	}
}
