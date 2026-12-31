package age

import (
	"testing"
	"time"
)

// TestNewStamp keeps no monotonic reading, which would hide the time a machine slept.
func TestNewStamp(t *testing.T) {
	t.Parallel()
	now := time.Now()
	if got, want := NewStamp(now), (Stamp{at: now.Round(0)}); got != want {
		t.Fatalf("NewStamp(%v) = %v, want %v, the wall clock alone", now, got.at, want.at)
	}
}

// TestStampWithin ends an age at its limit, after the fetch and before it.
func TestStampWithin(t *testing.T) {
	t.Parallel()
	const limit = time.Hour
	fetched := time.Now()
	s := NewStamp(fetched)
	for away, want := range map[time.Duration]bool{
		0: true, limit - time.Nanosecond: true, limit: false, time.Nanosecond - limit: true, -limit: false,
	} {
		if got := s.Within(limit, fetched.Add(away)); got != want {
			t.Errorf("Within(%v) %v from the fetch = %t, want %t", limit, away, got, want)
		}
	}
}
