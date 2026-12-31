package age

import "time"

// Stamp is the instant of a fetch.
type Stamp struct {
	at time.Time
}

// NewStamp returns the stamp of a fetch at now.
func NewStamp(now time.Time) Stamp {
	return Stamp{at: now.Round(0)}
}

// Within reports whether now is less than limit away from the fetch, on either side: a
// wall clock set back by limit or more cannot tell the age of the value.
func (s Stamp) Within(limit time.Duration, now time.Time) bool {
	return now.Sub(s.at).Abs() < limit
}
