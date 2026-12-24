package retry

import (
	"sync/atomic"
	"time"
)

// After is the pause that follows a failed call or a forced one.
const After = 30 * time.Second

// Backoff holds the end of the current pause. It is safe for concurrent use, and
// its zero value holds no pause.
type Backoff struct {
	until atomic.Pointer[time.Time]
}

// Waiting reports whether now comes before the end of the current pause.
func (b *Backoff) Waiting(now time.Time) bool {
	return inside(b.until.Load(), now)
}

// Ended reports whether the current pause is over at now, false without one.
func (b *Backoff) Ended(now time.Time) bool {
	until := b.until.Load()
	return until != nil && !now.Before(*until)
}

// Hold starts a pause that ends at until.
func (b *Backoff) Hold(until time.Time) {
	b.until.Store(&until)
}

// Reset ends the pause after a call that succeeded.
func (b *Backoff) Reset() {
	b.until.Store(nil)
}

// Claim starts a pause at now unless now comes before the end of the current one or a
// concurrent call changes the pause first.
func (b *Backoff) Claim(now time.Time) {
	b.claimAfter(b.until.Load(), now)
}

// claimAfter starts a pause at now unless now comes before last, the end of the pause
// its caller loaded, or the pause has changed since that load.
func (b *Backoff) claimAfter(last *time.Time, now time.Time) {
	if !inside(last, now) {
		b.until.CompareAndSwap(last, pauseFrom(now))
	}
}

// inside reports whether now comes before until, the end of a pause.
func inside(until *time.Time, now time.Time) bool {
	return until != nil && now.Before(*until)
}

// pauseFrom returns the end of a pause that starts at now.
func pauseFrom(now time.Time) *time.Time {
	until := now.Add(After)
	return &until
}
