package cred

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestRefusalWait waits 2 minutes after one refusal, and after more of them 16 minutes
// doubled with every second one, 256 minutes at most.
func TestRefusalWait(t *testing.T) {
	const many = 1 << 40
	want := map[int]time.Duration{-1: 0, 0: 0, many: longest}
	for i, wait := range refusalWaits() {
		want[i+1] = wait
	}
	for n, wait := range want {
		if got := refusalWait(n); got != wait {
			t.Errorf("refusalWait(%d) = %v, want %v", n, got, wait)
		}
	}
}

// TestIsRefusal tells a refused login from one that meets a limit or an outage.
func TestIsRefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		err            error
		refusal, limit bool
	}{
		"none":        {nil, false, false},
		"bad request": {&OAuth2Error{Status: http.StatusBadRequest}, true, false},
		"redirect":    {fmt.Errorf("wrapped: %w", &OAuth2Error{Status: http.StatusFound}), true, false},
		"no session":  {fmt.Errorf("wrapped: %w", ErrInvalidTokenResponse), true, false},
		"limit":       {fmt.Errorf("wrapped: %w", &OAuth2Error{Status: http.StatusTooManyRequests}), false, true},
		"bad gateway": {&OAuth2Error{Status: http.StatusBadGateway}, false, false},
		"no answer":   {errOutage, false, false},
	} {
		if refusal, limit := isRefusal(tc.err), isLimit(tc.err); refusal != tc.refusal || limit != tc.limit {
			t.Errorf("%s: isRefusal(%v) = %t and isLimit = %t, want %t and %t", name, tc.err, refusal, limit,
				tc.refusal, tc.limit)
		}
	}
}

// TestAccountTake gives the turn to one login at a time, in the order they came: each
// waits for it at most for the timeout of a login.
func TestAccountTake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const callers, login = 5, 3 * time.Second
		a, start := accountOf(t, nil), time.Now()
		got := make([]string, callers)
		var wg sync.WaitGroup
		for i := range got {
			wg.Go(func() {
				taken := a.take(t.Context())
				got[i] = fmt.Sprintf("%v %t", time.Since(start), taken)
				if taken {
					time.Sleep(login)
					a.leave()
				}
			})
			synctest.Wait()
		}
		wg.Wait()
		const want = "0s true|3s true|6s true|9s true|10s false"
		if turns := strings.Join(got, "|"); turns != want {
			t.Fatalf("turns of 5 logins of 3s = %q, want %q", turns, want)
		}
	})
}

// TestAccountTakeQueue lets 1024 logins wait for their turn and refuses one more at
// once.
func TestAccountTakeQueue(t *testing.T) {
	const waiting = 1024
	synctest.Test(t, func(t *testing.T) {
		a := accountOf(t, nil)
		a.turn <- struct{}{}
		turns := make(chan bool, waiting)
		for range waiting {
			go func() {
				taken := a.take(t.Context())
				if taken {
					a.leave()
				}
				turns <- taken
			}()
		}
		synctest.Wait()
		start := time.Now()
		if taken := a.take(t.Context()); taken || time.Since(start) != 0 {
			t.Fatalf("take behind 1024 waiting logins = %t after %v, want false at once", taken, time.Since(start))
		}
		a.leave()
		for range waiting {
			if taken := <-turns; !taken {
				t.Fatal("take of a waiting login = false, want true once the turn is free")
			}
		}
		if taken := a.take(t.Context()); !taken {
			t.Fatal("take once the queue is empty = false, want true")
		}
	})
}

// TestAccountTry lists the tenants that opened and have not failed since, whatever the
// failure, the last to open at the end.
func TestAccountTry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{}
		a := accountOf(t, srv)
		for i, st := range []struct {
			status                int
			tenant, outcome, want string
		}{
			{http.StatusOK, "a", "open", `["" "a"]`},
			{http.StatusOK, "b", "open", `["" "a" "b"]`},
			{http.StatusOK, "a", "open", `["" "b" "a"]`},
			{http.StatusOK, "", "open", `["b" "a" ""]`},
			{http.StatusUnauthorized, "b", "401", `["a" ""]`},
			{http.StatusTooManyRequests, "c", "429", `["a" ""]`},
			{http.StatusBadGateway, "a", "502", `[""]`},
			{0, "", "unanswered", `[]`},
		} {
			srv.status = answering(st.status)
			tok, err := a.try(t.Context(), st.tenant)
			if got := outcome(err); got != st.outcome || (tok == nil) != (st.outcome != "open") {
				t.Fatalf("step %d: try of %q = %v, %s with %v, want %s", i, st.tenant, tok, got, err, st.outcome)
			}
			if got := fmt.Sprintf("%q", a.proven); got != st.want {
				t.Fatalf("step %d: proven after %q answered with %d = %s, want %s", i, st.tenant, st.status, got,
					st.want)
			}
		}
	})
}

// TestAccountTryBound forgets, of more than 1024 tenants that opened, the one that did
// longest ago.
func TestAccountTryBound(t *testing.T) {
	const kept = 1024
	a := accountOf(t, &loginServer{})
	for i := range kept + 1 {
		if _, err := a.try(t.Context(), strconv.Itoa(i)); err != nil {
			t.Fatalf("try of %d = %v, want nil", i, err)
		}
		want, first := min(i+2, kept), ""
		if i+2 > kept {
			first = strconv.Itoa(i + 1 - kept)
		}
		if len(a.proven) != want || a.proven[0] != first {
			t.Fatalf("proven after %d tenants = %d from %q, want %d from %q", i+1, len(a.proven), a.proven[0], want,
				first)
		}
	}
}

// TestAccountHold keeps the wait that ends last, with its cause, and has a tenant that
// the server denied wait as long again after it, 2 minutes at most.
func TestAccountHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const most = 2 * time.Minute
		a, start := accountOf(t, nil), time.Now()
		for i, st := range []struct {
			cause error
			wait  time.Duration
			want  error
			end   time.Duration
			lag   time.Duration
		}{
			{errSource, time.Second, errSource, time.Second, time.Second},
			{errOutage, most, errOutage, most, most},
			{errSource, most - time.Nanosecond, errOutage, most, most},
			{errSource, most + time.Nanosecond, errSource, most + time.Nanosecond, most},
		} {
			a.hold(st.cause, st.wait)
			end := start.Add(st.end)
			before, at := a.backoff.Waiting(end.Add(-time.Nanosecond)), a.backoff.Waiting(end)
			if !errors.Is(a.cause, st.want) || a.lag != st.lag || !before || at {
				t.Fatalf("step %d: hold(%v, %v) = a wait for %v with %v to add, until %v: %t and %t, want %v, %v, "+
					"true and false", i, st.cause, st.wait, a.cause, a.lag, st.end, before, at, st.want, st.lag)
			}
		}
	})
}

// TestAccountCrowded admits four strays at once and one more every 30s.
func TestAccountCrowded(t *testing.T) {
	a, now := accountOf(t, nil), time.Now()
	fill := func(now time.Time, strays int) {
		t.Helper()
		for i := range strays {
			if a.crowded(now) {
				t.Fatalf("crowded after %d strays = true, want false before %d", i, strays)
			}
			a.stray(now)
		}
		if !a.crowded(now) {
			t.Fatalf("crowded after %d strays = false, want true", strays)
		}
	}
	const most = 4
	fill(now, most)
	if !a.crowded(now.Add(pause - time.Nanosecond)) {
		t.Fatal("crowded within 30s of four strays = false, want true")
	}
	fill(now.Add(pause), 1)
	fill(now.Add(3*pause), 2)
	fill(now.Add(time.Hour), most)
}
