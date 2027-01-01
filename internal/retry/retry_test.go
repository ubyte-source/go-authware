package retry

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

// An instant, a day and the documented 30s pause.
const (
	epochSeconds = 1_800_000_000
	day          = 24 * time.Hour
	pause        = 30 * time.Second
)

// epoch is the instant the tests start their pauses at, past a whole second.
func epoch() time.Time { return time.Unix(epochSeconds, 1) }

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
		for at, want := range map[time.Duration]bool{
			0: true, end - time.Nanosecond: true, end: false, end + time.Nanosecond: false,
		} {
			if got := b.Waiting(epoch().Add(at)); got != want {
				t.Errorf("after Hold(+%v) Waiting(+%v) = %t, want %t", end, at, got, want)
			}
		}
	}
}

// stepped returns now as read after a step of the wall clock, which leaves alone the
// monotonic reading, the second word of a time.Time.
func stepped(now time.Time, step time.Duration) time.Time {
	words := func(t *time.Time) reflect.Value {
		return reflect.NewAt(reflect.TypeFor[[2]int64](), reflect.ValueOf(t).UnsafePointer()).Elem()
	}
	set := now.Add(step)
	words(&set).Index(1).Set(words(&now).Index(1))
	return set
}

// TestBackoffKeepsTheMonotonicReading holds and claims a pause whose end stays where it
// is when the wall clock steps back or ahead.
func TestBackoffKeepsTheMonotonicReading(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for name, start := range map[string]func(*Backoff){
		"Hold":  func(b *Backoff) { b.Hold(now.Add(pause)) },
		"Claim": func(b *Backoff) { b.Claim(now) },
	} {
		var b Backoff
		start(&b)
		for _, step := range []time.Duration{-day, day} {
			last, end := stepped(now.Add(pause-time.Nanosecond), step), stepped(now.Add(pause), step)
			if !b.Waiting(last) || b.Ended(last) || b.Waiting(end) || !b.Ended(end) {
				t.Errorf("after %s and a step of %v, the pause to %v waits at %v or is over later than %v", name, step,
					now.Add(pause), last, end)
			}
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
		{0, pause}, {pause - time.Nanosecond, pause}, {pause, 2 * pause}, {day, day + pause},
	} {
		b.Claim(epoch().Add(st.at))
		last, ended := b.Waiting(epoch().Add(st.end-time.Nanosecond)), b.Waiting(epoch().Add(st.end))
		if !last || ended {
			t.Fatalf("step %d: after Claim(+%v), Waiting(+%v - 1ns) = %t and Waiting(+%v) = %t; want true, then false",
				i, st.at, st.end, last, st.end, ended)
		}
	}
}

// TestBackoffConcurrent calls each method of one Backoff first in two goroutines, which
// nothing orders.
func TestBackoffConcurrent(t *testing.T) {
	t.Parallel()
	var b Backoff
	var wg sync.WaitGroup
	for _, use := range []func(){
		func() { b.Claim(epoch()) },
		func() { b.Hold(epoch()) },
		b.Reset,
		func() {
			if b.Ended(epoch().Add(-time.Nanosecond)) {
				t.Error("Ended before the end of any pause = true, want false")
			}
		},
		func() {
			if b.Waiting(epoch().Add(pause)) {
				t.Error("Waiting at the end of the longest pause = true, want false")
			}
		},
	} {
		wg.Go(use)
		wg.Go(use)
	}
	wg.Wait()
}

// TestBackoffClaimKeepsAConcurrentHold races a claim and a failure on one Backoff after
// the other: whichever comes first, the pause of the failure stays.
func TestBackoffClaimKeepsAConcurrentHold(t *testing.T) {
	t.Parallel()
	backoffs := make([]Backoff, 200_000)
	var racing sync.WaitGroup
	for range 2 {
		racing.Go(func() {
			for i := range backoffs {
				backoffs[i].Claim(epoch())
			}
		})
	}
	racing.Go(func() {
		for i := range backoffs {
			backoffs[i].Hold(epoch().Add(pause + 1))
		}
	})
	racing.Wait()
	for i := range backoffs {
		if !backoffs[i].Waiting(epoch().Add(pause)) {
			t.Fatalf("Waiting at the end of the claim's pause = false on Backoff %d, want the pause of the failure", i)
		}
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
