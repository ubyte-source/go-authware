package cred

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"math"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/age"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// The default skew of NewCachedSource and the source calls after a retry, another, the
// one at the expiry and a recovery.
const (
	wantSkew      = 30 * time.Second
	retried       = 3
	retriedAgain  = 4
	triedAtExpiry = 5
	recovered     = 6
)

// TestNewCachedSource reports every problem at once: the nil source and each negative
// option, a nil one skipped.
func TestNewCachedSource(t *testing.T) {
	const noSource, skew, timeout = "nil token source", "skew is negative", "timeout is negative"
	for _, tc := range []struct {
		src      TokenSource
		opts     []CacheOption
		problems []string
	}{
		{nil, nil, []string{noSource}},
		{&sequence{}, []CacheOption{WithSkew(-1)}, []string{skew}},
		{&sequence{}, []CacheOption{nil, WithTimeout(-1)}, []string{timeout}},
		{nil, []CacheOption{WithSkew(-1), nil, WithTimeout(-1)}, []string{noSource, skew, timeout}},
	} {
		_, err := NewCachedSource(tc.src, tc.opts...)
		checkProblems(t, err, err, tc.problems...)
	}
}

// TestNewCachedSourceDefaults gets no logger, then a nil one: a failure is logged
// nowhere, not even to the default one.
func TestNewCachedSourceDefaults(t *testing.T) {
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	for _, opt := range []CacheOption{nil, WithErrorLog(nil)} {
		c, err := NewCachedSource(&sequence{}, WithTimeout(0), opt)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		got := c.settings
		got.report(t.Context(), errSource)
		if got.skew != wantSkew || got.timeout != wantTimeout || logs.Len() != 0 {
			t.Fatalf("defaults = %+v, logged %q, want skew 30s, timeout 10s and nothing", got, logs.String())
		}
	}
}

// TestCachedSourceTokenBackoff fails each refresh of a token, by a 401 or an error, due
// the skew before it expires: the token is served until then, and no refresh starts for
// 30s after a failed one, but the one at the expiry, when no token is left to serve.
func TestCachedSourceTokenBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		const skew = 10*time.Minute + time.Nanosecond
		c, src := newCache(t, time.Hour, WithSkew(skew))
		start := time.Now()
		moveTo := func(d time.Duration) { time.Sleep(time.Until(start.Add(d))) }
		first := nextToken(t, c)
		causes := []error{errSource, &OAuth2Error{Status: http.StatusUnauthorized}}
		const due = time.Hour - skew
		for i, st := range []struct {
			at                 time.Duration
			calls              int64
			failed, backingOff bool
		}{
			{due - time.Nanosecond, 1, false, false}, {due, 2, false, false}, {due + time.Second, 2, false, false},
			{due + pause - time.Nanosecond, 2, false, false}, {due + pause, retried, false, false},
			{time.Hour - time.Nanosecond, retriedAgain, false, false}, {time.Hour, triedAtExpiry, true, false},
			{time.Hour, triedAtExpiry, true, true}, {time.Hour + pause - time.Nanosecond, triedAtExpiry, true, true},
		} {
			moveTo(st.at)
			src.fail(causes[i%len(causes)])
			tok, err := c.Token(t.Context())
			if errors.Is(err, errSource) != st.failed || errors.Is(err, errRefreshBackoff) != st.backingOff ||
				(tok == first) == st.failed || src.calls.Load() != st.calls {
				t.Fatalf("step %d: Token = %v, %v after %d calls, want %+v", i, tok, err, src.calls.Load(), st)
			}
		}
		src.fail(nil)
		moveTo(time.Hour + pause)
		if got := mustToken(t, c) + "," + mustToken(t, c); got != "t6,t6" || src.calls.Load() != recovered {
			t.Fatalf("two Tokens after the backoff = %s after %d calls, want t6 twice after 6", got, src.calls.Load())
		}
	})
}

// TestWithErrorLog logs the error of each failed refresh, itself and not its text, also
// while the cached token serves, and no call that the pause after one refuses.
func TestWithErrorLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		causes := &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if _, ok := a.Value.Any().(error); ok {
				a.Key += " itself"
			}
			return a
		}}
		c, src := newCache(t, time.Hour, WithErrorLog(slog.New(slog.NewTextHandler(&logs, causes))))
		src.fail(errSource)
		_, first := c.Token(t.Context())
		src.fail(nil)
		time.Sleep(pause)
		mustToken(t, c)
		src.fail(errSource)
		time.Sleep(time.Hour - pause/2)
		for i, want := range []error{nil, errSource, errRefreshBackoff} {
			if _, err := c.Token(t.Context()); !errors.Is(err, want) || want != nil && !errors.Is(err, errSource) {
				t.Fatalf("Token %d of a failing source, 15s before expiry, at it and 15s after = %v, want %v", i, err,
					want)
			}
			time.Sleep(pause / 2)
		}
		const want = `level=WARN msg="cred: token refresh failed" "error itself"="test: source failed"`
		synctest.Wait()
		got := logs.String()
		if !errors.Is(first, errSource) || strings.Count(got, want) != 3 || strings.Count(got, "\n") != 3 {
			t.Fatalf("first Token = %v, log = %q, want each of the three failed refreshes warned once", first, got)
		}
	})
}

// TestWithErrorLogAsks has the log of a program send each record with a token of the
// source that logs to it: a line of the program has the failure of the refresh, and the
// record of that failure the pause after it, both at once.
func TestWithErrorLogAsks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c *CachedSource
		var asked []error
		logger := askingLog(2, func() {
			_, err := c.Token(t.Context())
			asked = append(asked, err)
		})
		c, src := newCache(t, time.Hour, WithErrorLog(logger))
		src.fail(errSource)
		start := time.Now()
		logger.Info("a line of the program")
		synctest.Wait()
		if len(asked) != 2 || !errors.Is(asked[0], errSource) || errors.Is(asked[0], errRefreshBackoff) ||
			!errors.Is(asked[1], errRefreshBackoff) || time.Since(start) != 0 {
			t.Fatalf("Token = %v to the log after %v, want errSource, then errRefreshBackoff, at once", asked,
				time.Since(start))
		}
	})
}

func TestWithSkewZero(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, src := newCache(t, time.Hour, WithSkew(0))
		mustToken(t, c)
		time.Sleep(time.Hour - time.Nanosecond)
		if got := mustToken(t, c); got != seq1 {
			t.Fatalf("before expiry = %s, want %s", got, seq1)
		}
		time.Sleep(time.Nanosecond)
		if got := mustToken(t, c); got != seq2 || src.calls.Load() != 2 {
			t.Fatalf("at expiry = %s after %d calls, want %s after 2", got, src.calls.Load(), seq2)
		}
	})
}

// TestCachedSourceToken serves the token another goroutine asked for until its skew, to
// a caller whose context has ended too, and another from then on: only the cache orders
// the two goroutines for the race detector, as a sleep does not.
func TestCachedSourceToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		c, src := newCache(t, time.Hour)
		go func() {
			if tok, err := c.Token(t.Context()); err != nil || tok.Value.Reveal() != seq1 {
				t.Errorf("first Token = %v, %v, want %s", tok, err, seq1)
			}
		}()
		time.Sleep(time.Hour - 30*time.Second - time.Nanosecond)
		ended, cancel := context.WithCancel(t.Context())
		cancel()
		for _, ctx := range []context.Context{t.Context(), ended} {
			if tok, err := c.Token(ctx); err != nil || tok.Value.Reveal() != seq1 {
				t.Fatalf("Token before the skew = %v, %v, want %s", tok, err, seq1)
			}
		}
		time.Sleep(time.Nanosecond)
		if got := mustToken(t, c); got != seq2 || src.calls.Load() != 2 {
			t.Fatalf("Token after the skew = %s after %d calls, want %s after 2", got, src.calls.Load(), seq2)
		}
	})
}

// TestCachedSourceTokenAllocs serves a fresh cached token without
// allocating.
func TestCachedSourceTokenAllocs(t *testing.T) {
	c, _ := newCache(t, time.Hour)
	first := nextToken(t, c)
	assertAllocs(t, 0, func() {
		if tok, err := c.Token(t.Context()); err != nil || tok != first {
			t.Fatalf("Token = %v, %v, want the cached %v", tok, err, first)
		}
	})
}

func TestCachedSourceTokenShortLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, src := newCache(t, 20*time.Second, WithSkew(math.MaxInt64))
		mustToken(t, c)
		time.Sleep(9 * time.Second)
		if got := mustToken(t, c); got != seq1 {
			t.Fatalf("Token within half the lifetime = %s, want %s", got, seq1)
		}
		time.Sleep(2 * time.Second)
		if got := mustToken(t, c); got != seq2 || src.calls.Load() != 2 {
			t.Fatalf("Token past half the lifetime = %s after %d calls, want %s after 2", got, src.calls.Load(), seq2)
		}
	})
}

// TestCachedSourceTokenSlowAnswer times from the arrival of a 20s answer: a token
// living 60s from the request has 40s left, so it is due 20s before expiry, and a
// failure that arrives once it expired serves none and starts its pause then.
func TestCachedSourceTokenSlowAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 20 * time.Second
		var calls atomic.Int64
		var failing atomic.Bool
		src := TokenSourceFunc(func(context.Context) (*Token, error) {
			value := "t" + strconv.FormatInt(calls.Add(1), decimalBase)
			tok := &Token{Value: secret.New(value), Expires: time.Now().Add(time.Minute)}
			time.Sleep(delay)
			if failing.Load() {
				return nil, errSource
			}
			return tok, nil
		})
		c, err := NewCachedSource(src)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		start := time.Now()
		moveTo := func(d time.Duration) { time.Sleep(time.Until(start.Add(d))) }
		mustToken(t, c)
		for i, at := range []time.Duration{2*delay - time.Nanosecond, 2 * delay} {
			moveTo(at)
			if got, want := mustToken(t, c), "t"+strconv.Itoa(i+1); got != want || calls.Load() != int64(i+1) {
				t.Fatalf("Token at %v = %s after %d calls, want %s after %d", at, got, calls.Load(), want, i+1)
			}
		}
		failing.Store(true)
		moveTo(2*delay + time.Minute - time.Nanosecond)
		failedAt := time.Now().Add(delay)
		if tok, err := c.Token(t.Context()); tok != nil || !errors.Is(err, errSource) {
			t.Fatalf("Token after a refresh that failed past expiry = %v, %v; want no token and errSource", tok, err)
		}
		time.Sleep(time.Until(failedAt.Add(pause - time.Nanosecond)))
		if _, err := c.Token(t.Context()); !errors.Is(err, errRefreshBackoff) || calls.Load() != retried {
			t.Fatalf("Token 30s after the failure arrived = %v after %d calls, want errRefreshBackoff after 3", err,
				calls.Load())
		}
	})
}

// checkBackingOff fails t unless c, which backs off, says so and why.
func checkBackingOff(t *testing.T, c *CachedSource, cause error) {
	t.Helper()
	_, err := c.Token(t.Context())
	if !errors.Is(err, errRefreshBackoff) || !errors.Is(err, cause) ||
		err.Error() != "cred: token refresh backing off after a failure: "+cause.Error() {
		t.Errorf("Token(backing off) = %v, want errRefreshBackoff wrapping %v", err, cause)
	}
}

// TestCachedSourceTokenBackoffWrapsTheFailure fails each caller for 30s after a refresh
// did with that failure, stored before the pause it starts and logged, whatever it is,
// also when a drop paces the drops or the source signs with a login that waits.
func TestCachedSourceTokenBackoffWrapsTheFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, src := newCache(t, 0)
		c.settings.resume = func(cause error, now time.Time, left time.Duration) time.Time {
			if stored := c.failure.Load(); stored == nil || !errors.Is(*stored, cause) {
				t.Errorf("failure stored when the pause for %v starts = %v, want it", cause, stored)
			}
			return resumeAfter(cause, now, left)
		}
		var logged atomic.Int32
		c.settings.report = reportTo(slog.New(markHandler{records: &logged}))
		ctx := markedContext(t)
		c.Invalidate(nextToken(t, c))
		time.Sleep(time.Second)
		causes := []error{&OAuth2Error{Status: http.StatusServiceUnavailable}, &heldError{err: errSource},
			ErrInvalidTokenResponse, ErrNoToken, ErrRotationNotSaved, errRefreshedExpired, context.DeadlineExceeded}
		for i, cause := range causes {
			src.fail(cause)
			_, err := c.Token(ctx)
			synctest.Wait()
			if n := int(logged.Load()); !errors.Is(err, cause) || err.Error() != cause.Error() || n != i+1 {
				t.Fatalf("Token(failing) = %v with %d failures logged, want %v alone with %d", err, n, cause, i+1)
			}
			for _, wait := range []time.Duration{0, pause - time.Nanosecond} {
				time.Sleep(wait)
				checkBackingOff(t, c, cause)
			}
			time.Sleep(time.Nanosecond)
		}
		src.fail(nil)
		if got := mustToken(t, c) + "," + mustToken(t, c); got != "t9,t9" {
			t.Fatalf("two Tokens after 7 failures = %s, want t9 twice: no source call while backing off", got)
		}
	})
}

// heldSource yields t1, t2, ... that live a minute, each once release lets it.
type heldSource struct {
	release chan struct{}
	calls   int
}

func (s *heldSource) Token(ctx context.Context) (*Token, error) {
	s.calls++
	value := "t" + strconv.Itoa(s.calls)
	select {
	case <-s.release:
		return &Token{Value: secret.New(value), Expires: time.Now().Add(time.Minute)}, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("test: %w", ctx.Err())
	}
}

// fetched is what a Token of a cache returned.
type fetched struct {
	tok *Token
	err error
}

// joinToken asks c for a token under ctx, and returns once that call waits.
func joinToken(ctx context.Context, c *CachedSource) <-chan fetched {
	got := make(chan fetched, 1)
	go func() {
		tok, err := c.Token(ctx)
		got <- fetched{tok, err}
	}()
	synctest.Wait()
	return got
}

// TestCachedSourceTokenLeaderCancel lets the caller that started a refresh give up: it
// gets an error, or the token still cached, and the refresh goes on for the others.
func TestCachedSourceTokenLeaderCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &heldSource{release: make(chan struct{})}
		c, err := NewCachedSource(src)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		// refresh has its first caller give up, and returns what that one and the next got.
		refresh := func(value string) (leader fetched, follower *Token) {
			ctx, cancel := context.WithCancel(t.Context())
			first, second := joinToken(ctx, c), joinToken(t.Context(), c)
			cancel()
			leader = <-first
			src.release <- struct{}{}
			next := <-second
			if next.err != nil || next.tok.Value.Reveal() != value {
				t.Fatalf("follower = %v, %v, want %s", next.tok, next.err, value)
			}
			return leader, next.tok
		}
		const want = "cred: token refresh: shared call abandoned: context canceled"
		leader, cached := refresh(seq1)
		if !errors.Is(leader.err, context.Canceled) || leader.err.Error() != want || leader.tok != nil {
			t.Errorf("leader = %v, %v, want %q", leader.tok, leader.err, want)
		}
		time.Sleep(time.Minute - time.Nanosecond)
		if leader, _ = refresh(seq2); leader.err != nil || leader.tok != cached || src.calls != 2 {
			t.Errorf("leader with a token still cached = %v, %v after %d calls, want that token after 2", leader.tok,
				leader.err, src.calls)
		}
	})
}

// TestCachedSourceTokenTimeout ends a refresh at its bound for every caller that shares
// it, and logs it once.
func TestCachedSourceTokenTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, bound := range []time.Duration{time.Nanosecond, time.Hour + time.Nanosecond} {
			var logged atomic.Int32
			c, err := NewCachedSource(TokenSourceFunc(func(ctx context.Context) (*Token, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			}), WithTimeout(bound), WithErrorLog(slog.New(markHandler{records: &logged})))
			if err != nil {
				t.Fatalf(wantCache, err)
			}
			start := time.Now()
			atOnce(func() {
				_, err := c.Token(markedContext(t))
				if waited := time.Since(start); !errors.Is(err, context.DeadlineExceeded) || waited != bound {
					t.Errorf("Token = %v after %v, want context.DeadlineExceeded after %v", err, waited, bound)
				}
			})
			synctest.Wait()
			if n := logged.Load(); n != 1 {
				t.Errorf("%d records of one refresh that %d callers share, want one", n, racers)
			}
		}
	})
}

func TestCachedSourceInvalidate(t *testing.T) {
	c, _ := newCache(t, 0)
	first := nextToken(t, c)
	c.Invalidate(nil)
	c.Invalidate(&Token{Value: secret.New(seq1)})
	if got := mustToken(t, c); got != seq1 {
		t.Fatalf("Token after a foreign Invalidate = %s, want %s kept", got, seq1)
	}
	c.Invalidate(first)
	if got := mustToken(t, c); got != seq2 {
		t.Fatalf("Token after Invalidate = %s, want %s", got, seq2)
	}
}

// TestCachedSourceInvalidatePaced drops the cached token at most once per pause: an
// Invalidate within 30s of the last drop keeps the token, also one refreshed since, and
// one after them drops it.
func TestCachedSourceInvalidatePaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const lifetime, refreshed = pause + pause/3, pause - pause/6
		c, src := newCache(t, lifetime)
		c.Invalidate(nextToken(t, c))
		mustToken(t, c)
		time.Sleep(refreshed)
		third := nextToken(t, c)
		time.Sleep(pause - refreshed - time.Nanosecond)
		c.Invalidate(third)
		if got := mustToken(t, c); got != seq3 || src.calls.Load() != retried {
			t.Fatalf("Token after an Invalidate within the pause = %s after %d calls, want %s after 3",
				got, src.calls.Load(), seq3)
		}
		time.Sleep(time.Nanosecond)
		c.Invalidate(third)
		if got := mustToken(t, c); got != "t4" || src.calls.Load() != retriedAgain {
			t.Fatalf("Token after an Invalidate past the pause = %s after %d calls, want t4 after 4", got,
				src.calls.Load())
		}
	})
}

// TestCachedSourceTokenDropped hands the refreshed token to every caller that waits for
// it, though the first one served drops it at once.
func TestCachedSourceTokenDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewCachedSource(TokenSourceFunc(func(context.Context) (*Token, error) {
			time.Sleep(time.Second)
			return &Token{Value: secret.New(seq1)}, nil
		}))
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		atOnce(func() {
			tok, err := c.Token(t.Context())
			if tok == nil || err != nil {
				t.Errorf("Token = %v, %v, want a token", tok, err)
			}
			c.Invalidate(tok)
		})
	})
}

// TestCachedSourceTokenFailuresConcurrent has callers refused in short pauses while
// other refreshes fail, for the race detector: each finds the failure of a refresh.
func TestCachedSourceTokenFailuresConcurrent(t *testing.T) {
	c, err := NewCachedSource(tokenWithError(errSource))
	if err != nil {
		t.Fatalf("NewCachedSource = %v, want nil", err)
	}
	c.settings.resume = func(_ error, now time.Time, _ time.Duration) time.Time {
		return now.Add(20 * time.Microsecond)
	}
	atOnce(func() {
		for range 512 {
			if tok, err := c.Token(t.Context()); tok != nil || !errors.Is(err, errSource) {
				t.Errorf("Token = %v, %v, want no token and errSource", tok, err)
			}
		}
	})
}

// TestCachedSourceDrop forces the interleavings of Invalidate: of two calls on an
// entry, which stays as it is, the second finds the drop and pause of the first, one
// that saw it before a refresh keeps the new one, and a drop is never dropped again.
func TestCachedSourceDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		c, src := newCache(t, 0, WithSkew(0))
		first := nextToken(t, c)
		seen, want := c.cur.Load(), entry{nextDrop: time.Now().Add(pause)}
		was := *seen
		c.drop(seen, first)
		dropped := c.cur.Load()
		c.drop(seen, first)
		if got := c.cur.Load(); got != dropped || *got != want || *seen != was {
			t.Fatalf("second drop of the entry %+v both saw = %+v, want the first drop %+v, its pause ending in 30s, "+
				"%+v, and the entry as it was, %+v", seen, got, dropped, want, was)
		}
		time.Sleep(pause)
		c.drop(dropped, nil)
		if got := c.cur.Load(); got != dropped {
			t.Fatalf("drop(nil) of an entry without a token = %+v, want %+v kept", got, dropped)
		}
		if got := mustToken(t, c); got != seq2 || src.calls.Load() != 2 || *dropped != want {
			t.Fatalf("Token after the drops = %s after %d calls, replacing %+v; want %s after 2, and that entry as it "+
				"was, %+v", got, src.calls.Load(), dropped, seq2, want)
		}
		refreshed := c.cur.Load()
		c.drop(seen, first)
		if got := c.cur.Load(); got != refreshed || got.tok.Value.Reveal() != seq2 {
			t.Fatalf("drop of the entry seen before the refresh = %+v, want %+v kept", got, refreshed)
		}
	})
}

// TestCachedSourceInvalidateKeepsAConcurrentRefresh races an Invalidate and the refresh
// of the token it drops, on one cache after the other: the new token always stays.
func TestCachedSourceInvalidateKeepsAConcurrentRefresh(t *testing.T) {
	stale, next := new(Token), new(Token)
	caches, seen := make([]CachedSource, 100_000), &entry{tok: stale}
	for i := range caches {
		caches[i].cur.Store(seen)
	}
	var racing sync.WaitGroup
	racing.Go(func() {
		for i := range caches {
			caches[i].Invalidate(stale)
		}
	})
	racing.Go(func() {
		for i := range caches {
			if c, e := &caches[i], (&entry{tok: next}); !c.replace(seen, e) {
				c.replace(c.cur.Load(), e)
			}
		}
	})
	racing.Wait()
	for i := range caches {
		if caches[i].cur.Load().tok != next {
			t.Fatalf("cache %d lost the token refreshed beside an Invalidate of the last one", i)
		}
	}
}

// TestCachedSourceFetchKeepsAConcurrentDrop drops the token due for refresh while its
// refresh runs: the new token is cached with the pause of that drop, so an Invalidate
// within 30s keeps it, and a refresh that fails pauses for 30s with no token to serve.
func TestCachedSourceFetchKeepsAConcurrentDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c *CachedSource
		var calls atomic.Int64
		src := TokenSourceFunc(func(context.Context) (*Token, error) {
			n := calls.Add(1)
			if n > 1 {
				c.Invalidate(c.cur.Load().tok)
			}
			if n > 2 {
				return nil, errSource
			}
			value := secret.New("t" + strconv.FormatInt(n, decimalBase))
			return &Token{Value: value, Expires: time.Now().Add(time.Hour)}, nil
		})
		var err error
		if c, err = NewCachedSource(src); err != nil {
			t.Fatalf(wantCache, err)
		}
		mustToken(t, c)
		time.Sleep(time.Hour - pause)
		dropped := time.Now()
		if got := mustToken(t, c); got != seq2 || !c.cur.Load().nextDrop.Equal(dropped.Add(pause)) {
			t.Fatalf("Token after a drop during its refresh = %s, cached %+v; want %s with the pause of the drop", got,
				c.cur.Load(), seq2)
		}
		c.Invalidate(c.cur.Load().tok)
		if got := mustToken(t, c); got != seq2 || calls.Load() != 2 {
			t.Fatalf("Token after an Invalidate within the pause = %s after %d calls, want %s after 2", got,
				calls.Load(), seq2)
		}
		time.Sleep(time.Hour - time.Second)
		if tok, err := c.Token(t.Context()); tok != nil || !errors.Is(err, errSource) {
			t.Fatalf("Token after a drop during a refresh that fails = %v, %v, want errSource", tok, err)
		}
		time.Sleep(pause - time.Nanosecond)
		checkBackingOff(t, c, errSource)
	})
}

// TestCachedSourceTokenClockSetBack serves no token whose fetch lies more than its
// lifetime ahead: a clock set back cannot tell its age.
func TestCachedSourceTokenClockSetBack(t *testing.T) {
	c, src := newCache(t, time.Hour)
	mustToken(t, c)
	ahead := *c.cur.Load()
	ahead.fetched = age.NewStamp(time.Now().Add(time.Hour + time.Minute))
	c.cur.Store(&ahead)
	src.fail(errSource)
	if tok, err := c.Token(t.Context()); tok != nil || !errors.Is(err, errSource) {
		t.Fatalf("Token of a clock set back = %v, %v, want no token and errSource", tok, err)
	}
}

func TestCachedSourceFetch(t *testing.T) {
	c, src := newCache(t, time.Hour)
	mustToken(t, c)
	tok, err := c.fetch(t.Context())
	if err != nil || tok.Value.Reveal() != seq1 || src.calls.Load() != 1 {
		t.Fatalf("fetch = %v, %v after %d calls, want the cached %s after 1", tok, err, src.calls.Load(), seq1)
	}
}

// TestCachedSourceFetchShares caches a copy of the token of the source with its
// header value rendered, never due without an expiry, and leaves the token of the
// source as it was.
func TestCachedSourceFetchShares(t *testing.T) {
	own := &Token{Value: secret.New(testPayload), Type: dpop}
	c, err := NewCachedSource(TokenSourceFunc(func(context.Context) (*Token, error) { return own, nil }))
	if err != nil {
		t.Fatalf(wantCache, err)
	}
	tok, err := c.fetch(t.Context())
	if err != nil {
		t.Fatalf("fetch = %v, want a cached copy", err)
	}
	if e := c.cur.Load(); tok == own || tok.rendered.Reveal() != dpopHeader || e.tok != tok || !e.fresh() ||
		!reflect.DeepEqual(own, &Token{Value: secret.New(testPayload), Type: dpop}) {
		t.Fatalf("fetch = %p rendering %q, fresh %t, source token %p %+v; want a cached copy rendering %q, never due, "+
			"and the source token as it was", tok, tok.rendered.Reveal(), e.fresh(), own, own, dpopHeader)
	}
}

// TestCachedSourceFetchResetsBackoff ends the pause of a failed refresh with a
// refresh that succeeds.
func TestCachedSourceFetchResetsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, src := newCache(t, time.Hour)
		c.backoff.Hold(time.Now().Add(pause))
		tok, err := c.fetch(t.Context())
		if waiting := c.backoff.Waiting(time.Now()); err != nil || tok.Value.Reveal() != seq1 || waiting {
			t.Fatalf("fetch = %v, %v after %d calls, backing off %t; want %s, not backing off", tok, err,
				src.calls.Load(), waiting, seq1)
		}
	})
}

// TestCachedSourceFetchExpired takes a token expiring as it arrives for a
// failed refresh: nothing is cached and no other refresh starts for 30s.
func TestCachedSourceFetchExpired(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		src := TokenSourceFunc(func(context.Context) (*Token, error) {
			calls.Add(1)
			return &Token{Value: secret.New("old"), Expires: time.Now()}, nil
		})
		c, err := NewCachedSource(src)
		if err != nil {
			t.Fatalf(wantCache, err)
		}
		if tok, err := c.Token(t.Context()); !errors.Is(err, ErrInvalidTokenResponse) || tok != nil ||
			c.cur.Load() != nil {
			t.Fatalf("Token(expired) = %v, %v, want ErrInvalidTokenResponse and nothing cached", tok, err)
		}
		time.Sleep(pause - time.Nanosecond)
		if tok, err := c.Token(t.Context()); !errors.Is(err, errRefreshBackoff) || tok != nil || calls.Load() != 1 {
			t.Fatalf("Token(backing off) = %v, %v after %d calls, want errRefreshBackoff after 1", tok, err,
				calls.Load())
		}
	})
}

// TestUnexpiredToken passes a token that expires after its answer arrives, not one
// that expires as it does or before, nor none; the answer takes 10s.
func TestUnexpiredToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const delay = 10 * time.Second
		for lifetime, want := range map[time.Duration]error{
			delay + time.Nanosecond: nil, delay: errRefreshedExpired, time.Second: errRefreshedExpired,
			-time.Hour: errRefreshedExpired,
		} {
			start := time.Now()
			src := TokenSourceFunc(func(context.Context) (*Token, error) {
				time.Sleep(delay)
				return &Token{Value: secret.New(seq1), Expires: start.Add(lifetime)}, nil
			})
			if tok, err := unexpiredToken(t.Context(), src); !errors.Is(err, want) || (tok == nil) != (want != nil) {
				t.Errorf("unexpiredToken(living %v, answered in %v) = %v, %v, want %v", lifetime, delay, tok, err, want)
			}
		}
		const text = "cred: token refresh: invalid token response: token already expired"
		if errRefreshedExpired.Error() != text {
			t.Errorf("errRefreshedExpired = %v, want %s", errRefreshedExpired, text)
		}
		if tok, err := unexpiredToken(t.Context(), nilSource{}); tok != nil || !errors.Is(err, ErrNoToken) {
			t.Errorf("unexpiredToken(no token) = %v, %v, want nil, ErrNoToken", tok, err)
		}
	})
}

func ExampleNewCachedSource() {
	src := TokenSourceFunc(func(context.Context) (*Token, error) {
		return &Token{Value: secret.New("abc"), Expires: time.Now().Add(time.Hour)}, nil
	})
	cached, err := NewCachedSource(src)
	if err != nil {
		fmt.Println(err)
		return
	}
	tok, err := cached.Token(context.Background())
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(tok.Value.Reveal())
	// Output: abc
}

func BenchmarkCachedSourceToken(b *testing.B) {
	src := &sequence{ttl: time.Hour}
	c, err := NewCachedSource(src)
	if err != nil {
		b.Fatalf(wantCache, err)
	}
	ctx := b.Context()
	if tok, err := c.Token(ctx); err != nil || tok.Value.Reveal() != seq1 {
		b.Fatalf("Token = %v, %v, want the cached %s", tok, err, seq1)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := c.Token(ctx); err != nil {
				b.Errorf("Token = %v, want the cached token", err)
				return
			}
		}
	})
	if n := src.calls.Load(); n != 1 {
		b.Fatalf("source calls = %d, want 1: every other Token is a cache hit", n)
	}
}
