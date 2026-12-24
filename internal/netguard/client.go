package netguard

import (
	"cmp"
	"net/http"
	"time"
)

// unlocated takes the Location off every answer that is not 2xx: http.Client would
// follow that of a redirect, or fail with its text when it is no URL.
type unlocated struct{ next http.RoundTripper }

// RoundTrip returns the answer of next, a redirect without its Location.
func (t unlocated) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.next.RoundTrip(r)
	if resp != nil && resp.StatusCode >= http.StatusMultipleChoices {
		resp.Header.Del("Location")
	}
	return resp, err
}

// Client returns a copy of base that follows no redirect and answers with it instead.
// Its timeout is the smaller positive value of base.Timeout and timeout, none when
// neither is positive; a nil base yields a fresh client.
func Client(base *http.Client, timeout time.Duration) *http.Client {
	c := &http.Client{}
	if base != nil {
		*c = *base
	}
	switch {
	case c.Timeout <= 0:
		c.Timeout = timeout
	case timeout > 0:
		c.Timeout = min(c.Timeout, timeout)
	}
	c.Transport = unlocated{cmp.Or(c.Transport, http.DefaultTransport)}
	return c
}
