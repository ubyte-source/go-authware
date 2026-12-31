package authware

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/age"
	"github.com/ubyte-source/go-authware/v2/internal/retry"
)

// staleLimit is how long a stale value is served, the documented 24 h.
const staleLimit = 24 * time.Hour

// countingSource answers each fetch with the number of fetches so far, or with
// errUpstream, after takes, while failing is set.
type countingSource struct {
	calls         atomic.Int32
	markedFetches atomic.Int32
	failing       atomic.Bool
	takes         time.Duration
}

// The value a forced refetch returns, and the one cached before it.
const (
	refetched = 3
	lastValue = 7
)

func (s *countingSource) fetch(ctx context.Context, _ time.Time) (int32, error) {
	if isMarked(ctx) {
		s.markedFetches.Add(1)
	}
	n := s.calls.Add(1)
	if s.failing.Load() {
		time.Sleep(s.takes)
		return 0, errUpstream
	}
	return n, nil
}

// newCountingCache returns a cache of src refetched once older than ttl.
func newCountingCache(src *countingSource, ttl time.Duration) *cache[int32] {
	return &cache[int32]{fetch: src.fetch, ttl: ttl, timeout: time.Second}
}

// cacheStep is one get at the offset from testUnix, with the value, error
// and total fetches expected.
type cacheStep struct {
	at      time.Duration
	result  int32
	want    error
	fetches int32
}

func runCacheSteps(t *testing.T, c *cache[int32], src *countingSource, steps []cacheStep) {
	t.Helper()
	for i, st := range steps {
		v, err := c.get(t.Context(), time.Unix(testUnix, 1).Add(st.at))
		if v != st.result || !errors.Is(err, st.want) || src.calls.Load() != st.fetches {
			t.Fatalf("step %d: get(+%v) = %d, %v after %d fetches; want %d, %v after %d",
				i, st.at, v, err, src.calls.Load(), st.result, st.want, st.fetches)
		}
	}
}

// TestCacheGetStale serves the last value for 24 h while refetches fail, and none once
// a refetch ends past them: each starts 30s after the failure of the one before,
// however long that took.
func TestCacheGetStale(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &countingSource{takes: 2 * fetchPause}
		c := newCountingCache(src, defaultKeysCacheTTL)
		runCacheSteps(t, c, src, []cacheStep{{at: 0, result: 1, fetches: 1}})
		src.failing.Store(true)
		ttl, backoff := defaultKeysCacheTTL, src.takes+fetchPause
		runCacheSteps(t, c, src, []cacheStep{
			{at: ttl, result: 1, fetches: 2},
			{at: ttl + backoff - time.Nanosecond, result: 1, fetches: 2},
			{at: ttl + backoff, result: 1, fetches: 3},
			{at: staleLimit - src.takes - time.Nanosecond, result: 1, fetches: 4},
			{at: staleLimit - time.Nanosecond, result: 1, fetches: 4},
			{at: staleLimit, want: errRetryBackoff, fetches: 4},
			{at: staleLimit + backoff, want: errUpstream, fetches: 5},
			{at: staleLimit + backoff + time.Second, want: errRetryBackoff, fetches: 5},
		})
		src.failing.Store(false)
		runCacheSteps(t, c, src, []cacheStep{{at: staleLimit + 2*backoff, result: 6, fetches: 6}})
		src.failing.Store(true)
		runCacheSteps(t, c, src, []cacheStep{{at: 2*staleLimit + 2*backoff - src.takes, want: errUpstream, fetches: 7}})
	})
}

// TestCacheGetLongTTL serves a value younger than its TTL, though older than the 24 h
// of staleLimit, while a failed forced refetch backs off for 30s, and nothing once
// expired, under a TTL near the longest one.
func TestCacheGetLongTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var src countingSource
		const ttl = math.MaxInt64 - fetchPause
		c := newCountingCache(&src, ttl)
		runCacheSteps(t, c, &src, []cacheStep{{at: 0, result: 1, fetches: 1}, {at: time.Second, result: 1, fetches: 1}})
		src.failing.Store(true)
		var gap retry.Backoff
		failed := time.Unix(testUnix, 1).Add(ttl - time.Second)
		if v, err := c.force(t.Context(), failed, &gap); !errors.Is(err, errUpstream) || v != 0 {
			t.Fatalf("force(failing) = %d, %v, want 0, errUpstream", v, err)
		}
		runCacheSteps(t, c, &src, []cacheStep{
			{at: ttl - time.Nanosecond, result: 1, fetches: 2},
			{at: ttl, want: errRetryBackoff, fetches: 2},
			{at: ttl - time.Second + fetchPause - time.Nanosecond, want: errRetryBackoff, fetches: 2},
			{at: ttl - time.Second + fetchPause, want: errUpstream, fetches: 3},
		})
	})
}

// TestCacheGetDuringForcedRefetch reads the cache while a refetch that another caller
// forced, bounded by the timeout, is in flight: get serves the value at once in its
// last instant, and a second force, which the gap pauses, waits for the refetched one.
func TestCacheGetDuringForcedRefetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const takes = time.Second
		c := &cache[int32]{ttl: time.Hour, timeout: time.Minute}
		c.fetch = func(ctx context.Context, _ time.Time) (int32, error) {
			if end, ok := ctx.Deadline(); !ok || time.Until(end) != c.timeout {
				t.Errorf("forced fetch until %v (%t), want a bound of %v", end, ok, c.timeout)
			}
			time.Sleep(takes)
			return refetched, nil
		}
		now := time.Now()
		c.snap.Store(&snapshot[int32]{fetched: age.NewStamp(now.Add(time.Nanosecond - c.ttl)), value: lastValue})
		var gap retry.Backoff
		for range 2 {
			go func() {
				if v, err := c.force(t.Context(), now, &gap); err != nil || v != refetched {
					t.Errorf("force = %d, %v, want %d of the one refetch", v, err, refetched)
				}
			}()
			synctest.Wait()
		}
		for _, want := range []int32{lastValue, refetched} {
			at := time.Now()
			if v, err := c.get(t.Context(), now); err != nil || v != want || time.Since(at) != 0 {
				t.Errorf("get %v into the refetch = %d, %v after %v, want %d at once", at.Sub(now), v, err,
					time.Since(at), want)
			}
			time.Sleep(2 * takes)
		}
	})
}

// TestCacheUpdate fetches once a backoff ends, then serves that value to a caller whose
// earlier now the backoff covered: the success ended it, and no other fetch starts.
func TestCacheUpdate(t *testing.T) {
	var src countingSource
	c := newCountingCache(&src, time.Minute)
	now := time.Unix(testUnix, 1)
	c.backoff.Hold(now.Add(fetchPause))
	for _, at := range []time.Duration{fetchPause, 0} {
		if v, err := c.update(t.Context(), now.Add(at)); err != nil || v != 1 {
			t.Fatalf("update(+%v) = %d, %v, want 1, the value of the one fetch", at, v, err)
		}
	}
}

// TestCacheRefetch starts no fetch when the fetch that ended after its caller
// looked stored a fresh value, or failed and backs off.
func TestCacheRefetch(t *testing.T) {
	var src countingSource
	c := newCountingCache(&src, time.Minute)
	now := time.Unix(testUnix, 1)
	for _, st := range []struct {
		at      time.Duration
		result  int32
		want    error
		fetches int32
		failing bool
	}{
		{at: 0, result: 1, fetches: 1},
		{at: time.Minute - time.Nanosecond, result: 1, fetches: 1},
		{at: time.Minute, want: errUpstream, fetches: 2, failing: true},
		{at: time.Minute + fetchPause - time.Nanosecond, want: errRetryBackoff, fetches: 2, failing: true},
	} {
		src.failing.Store(st.failing)
		v, err := c.refetch(t.Context(), now.Add(st.at))
		if v != st.result || !errors.Is(err, st.want) || src.calls.Load() != st.fetches {
			t.Fatalf("refetch(+%v) = %d, %v after %d fetches; want %d, %v after %d", st.at, v, err,
				src.calls.Load(), st.result, st.want, st.fetches)
		}
	}
}

// TestCacheForcePausedGets serves, while the gap pauses forced refetches, the
// value get returns, refetched under the caller's context once it expired.
func TestCacheForcePausedGets(t *testing.T) {
	var src countingSource
	const ttl = 10 * time.Second
	c := newCountingCache(&src, ttl)
	runCacheSteps(t, c, &src, []cacheStep{{at: 0, result: 1, fetches: 1}})
	now := time.Unix(testUnix, 1)
	var gap retry.Backoff
	gap.Claim(now)
	for _, want := range []struct {
		at                 time.Duration
		value, markedCalls int32
	}{{at: ttl - time.Nanosecond, value: 1}, {at: ttl, value: 2, markedCalls: 1}} {
		if v, err := c.force(marked(t), now.Add(want.at), &gap); err != nil || v != want.value ||
			src.markedFetches.Load() != want.markedCalls {
			t.Fatalf("force(paused) %v later = %d, %v after %d marked fetches; want %d after %d", want.at, v, err,
				src.markedFetches.Load(), want.value, want.markedCalls)
		}
	}
}

// TestCacheForceWaitEndsWithTheContext stops waiting for the refetch in flight once the
// caller's context ends, whether the gap pauses forced ones or not.
func TestCacheForceWaitEndsWithTheContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		c := &cache[int32]{ttl: time.Hour, timeout: time.Hour, fetch: func(context.Context, time.Time) (int32, error) {
			<-release
			return 1, nil
		}}
		now := time.Now()
		first := make(chan error, 1)
		go func() {
			_, err := c.get(t.Context(), now)
			first <- err
		}()
		synctest.Wait()
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		var free, claimed retry.Backoff
		claimed.Claim(now)
		for _, gap := range []*retry.Backoff{&free, &claimed} {
			if _, err := c.force(ended, now, gap); !errors.Is(err, context.Canceled) {
				t.Errorf("force(ended, paused %t) = %v, want context.Canceled", gap.Waiting(now), err)
			}
		}
		close(release)
		if err := <-first; err != nil {
			t.Errorf("get = %v, want the value", err)
		}
	})
}

// TestCacheForcePausedEndedContextGets serves the fresh value to a caller whose
// context has ended while the gap pauses forced refetches and none is in flight.
func TestCacheForcePausedEndedContextGets(t *testing.T) {
	var src countingSource
	c := newCountingCache(&src, time.Hour)
	runCacheSteps(t, c, &src, []cacheStep{{at: 0, result: 1, fetches: 1}})
	now := time.Unix(testUnix, 1)
	var gap retry.Backoff
	gap.Claim(now)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if v, err := c.force(ended, now, &gap); err != nil || v != 1 || src.calls.Load() != 1 {
		t.Fatalf("force(ended, paused) = %d, %v after %d fetches; want 1 after 1", v, err, src.calls.Load())
	}
}

// lateContext is a context that does not end and runs the function when its error is
// read, which a group does between its look at the pauses and its lock.
type lateContext func()

func (lateContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (lateContext) Done() <-chan struct{}       { return nil }
func (lateContext) Value(any) any               { return nil }

func (late lateContext) Err() error {
	late()
	return nil
}

// TestCacheForceOnce ends another refetch between the look of force at the pauses and
// its start: the gap that one claimed, or its failure alone, lets force start none.
func TestCacheForceOnce(t *testing.T) {
	now := time.Unix(testUnix, 1)
	var gap, another retry.Backoff
	for _, tc := range []struct {
		claimed     *retry.Backoff
		other, want error
		result      int32
	}{{claimed: &gap, result: 1}, {claimed: &another, other: errUpstream, want: errRetryBackoff}} {
		gap.Reset()
		var src countingSource
		src.failing.Store(tc.other != nil)
		c := newCountingCache(&src, time.Hour)
		ctx := lateContext(func() {
			if v, err := c.force(t.Context(), now, tc.claimed); v != tc.result || !errors.Is(err, tc.other) {
				t.Errorf("the other force = %d, %v, want %d, %v", v, err, tc.result, tc.other)
			}
		})
		if v, err := c.force(ctx, now, &gap); v != tc.result || !errors.Is(err, tc.want) || src.calls.Load() != 1 {
			t.Errorf("force after another = %d, %v after %d fetches, want %d, %v after 1", v, err, src.calls.Load(),
				tc.result, tc.want)
		}
	}
}

// TestCacheForcePausedFetch forces a refetch at now that a pause of the fetch itself
// refuses: that is neither a failure nor a refetch, so the next force fetches at once.
// An error that wraps the pause of another cache is a failure: the next force waits.
func TestCacheForcePausedFetch(t *testing.T) {
	now := time.Unix(testUnix, 1)
	for _, tc := range []struct {
		refusal, want error
		value         int32
	}{{errRetryBackoff, nil, 2}, {fmt.Errorf("test: %w", errRetryBackoff), errRetryBackoff, 0}} {
		var calls int32
		c := &cache[int32]{ttl: time.Hour, timeout: time.Second}
		c.fetch = func(_ context.Context, at time.Time) (int32, error) {
			calls++
			if !at.Equal(now) {
				t.Errorf("fetch at %v, want %v", at, now)
			}
			if calls == 1 {
				return 0, tc.refusal
			}
			return calls, nil
		}
		c.snap.Store(&snapshot[int32]{fetched: age.NewStamp(now), value: 1})
		var gap retry.Backoff
		_, refused := c.force(t.Context(), now, &gap)
		if v, err := c.force(t.Context(), now, &gap); !errors.Is(refused, tc.refusal) || !errors.Is(err, tc.want) ||
			v != tc.value {
			t.Errorf("force twice = %v, then %d, %v, want %v, then %d, %v", refused, v, err, tc.refusal, tc.value,
				tc.want)
		}
	}
}
