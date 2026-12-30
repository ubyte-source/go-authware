package cred

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// tenantToken returns the token of the session of tenant, or the error of src.
func tenantToken(t *testing.T, src TokenSource, tenant string) (*Token, error) {
	t.Helper()
	ctx, err := WithTenant(t.Context(), tenant)
	if err != nil {
		t.Fatalf("WithTenant(%q) = %v, want a context", tenant, err)
	}
	return src.Token(ctx)
}

// mustOpen returns the token of the session of tenant, which src has or opens.
func mustOpen(t *testing.T, src TokenSource, tenant string) *Token {
	t.Helper()
	tok, err := tenantToken(t, src, tenant)
	if err != nil || tok == nil {
		t.Fatalf("token of %s = %v, %v, want a session", tenant, tok, err)
	}
	return tok
}

// TestSessionsTokenNoTenants refuses a tenant when the login has no member to name it.
func TestSessionsTokenNoTenants(t *testing.T) {
	srv := &loginServer{}
	cfg := loginConfig(srv)
	cfg.TenantMember = ""
	s := loginSigner(t, cfg)
	const want = "sign: cred: credential unavailable: cred: invalid tenant: the login has no tenants"
	if got, err := sessionOf(t, s, "alpha"); got != "" || err == nil || !errors.Is(err, ErrInvalidTenant) ||
		!errors.Is(err, ErrCredential) || err.Error() != want || srv.seen() != "" {
		t.Fatalf("session of alpha = %q, %v after %q, want %s and no login", got, err, srv.seen(), want)
	}
	if got, err := sessionOf(t, s, ""); err != nil || got != "sid=-1" {
		t.Fatalf("session without a tenant = %q, %v, want sid=-1", got, err)
	}
}

// TestSessionsTokenKeepsContext logs in, tells whose refusal it is and reports it under
// the values of the request's context.
func TestSessionsTokenKeepsContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{status: failingOnly(http.StatusUnauthorized, "typo")}
		marks := 0
		var logged atomic.Int32
		cfg := loginConfig(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if isMarked(r.Context()) {
				marks++
			}
			return srv.RoundTrip(r)
		}))
		cfg.ErrorLog = slog.New(markHandler{records: &logged})
		ctx, err := WithTenant(markedContext(t), "typo")
		if err != nil {
			t.Fatalf("WithTenant = %v, want a context", err)
		}
		_, err = mustSessions(t, cfg).Token(ctx)
		synctest.Wait()
		if !errors.Is(err, ErrInvalidTenant) || srv.seen() != "typo -" || marks != 2 || logged.Load() != 1 {
			t.Fatalf("token of typo = %v after %q, %d logins and %d records under its context, want ErrInvalidTenant, "+
				"two and one", err, srv.seen(), marks, logged.Load())
		}
	})
}

// TestSessionsTokenLog has the log of a program ask for the sessions of two tenants for
// each record: a line of the program makes the logins that fail, and the records of
// these find both tenants held at once.
func TestSessionsTokenLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var src *sessions
		var asked []string
		srv := &loginServer{status: failingOnly(http.StatusTooManyRequests, "", "alpha")}
		cfg := loginConfig(srv)
		cfg.ErrorLog = askingLog(3, func() {
			for _, tenant := range []string{"alpha", "beta"} {
				_, err := tenantToken(t, src, tenant)
				asked = append(asked, outcome(err))
			}
		})
		src = mustSessions(t, cfg)
		start := time.Now()
		cfg.ErrorLog.Info("a line of the program")
		synctest.Wait()
		if got := strings.Join(asked, " "); got != "429 429 429 429 429 429" || srv.seen() != "alpha -" ||
			time.Since(start) != 0 {
			t.Fatalf("tokens of alpha and beta = %q to the log after %q and %v, want each held at once by the 429", got,
				srv.seen(), time.Since(start))
		}
	})
}

// TestSessionsTokenShared opens one session for the concurrent requests of a tenant,
// and lets the requests of an open one pass while another tenant logs in.
func TestSessionsTokenShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{}
		s := loginSigner(t, loginConfig(slowly(srv, time.Second)))
		if _, err := sessionOf(t, s, "alpha"); err != nil {
			t.Fatalf("session of alpha = %v, want nil", err)
		}
		start := time.Now()
		const callers = 16
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				if got, err := sessionOf(t, s, "beta"); err != nil || got != "sid=beta-2" {
					t.Errorf("session of beta = %q, %v, want sid=beta-2", got, err)
				}
			})
		}
		synctest.Wait()
		if got, err := sessionOf(t, s, "alpha"); err != nil || got != "sid=alpha-1" || time.Since(start) != 0 {
			t.Fatalf("session of alpha during the login of beta = %q, %v after %v, want sid=alpha-1 at once", got, err,
				time.Since(start))
		}
		wg.Wait()
		if got := srv.seen(); got != "alpha beta" {
			t.Fatalf("logins = %q, want one for each tenant", got)
		}
	})
}

// TestSessionsTokenRefusedTenant logs in again to a tenant that the server refuses
// alone after the documented waits and not before, and starts over once it has opened.
func TestSessionsTokenRefusedTenant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{status: failingOnly(http.StatusUnauthorized, "alpha")}
		src := mustSessions(t, loginConfig(srv))
		refused := func(logins int) {
			t.Helper()
			_, err := tenantToken(t, src, "alpha")
			if got := strings.Count(srv.seen(), "alpha"); !errors.Is(err, ErrInvalidTenant) || got != logins {
				t.Fatalf("token of alpha = %v after %d logins, want ErrInvalidTenant after %d", err, got, logins)
			}
		}
		refused(1)
		waits := refusalWaits()
		for i, wait := range waits {
			time.Sleep(wait - time.Nanosecond)
			refused(i + 1)
			time.Sleep(time.Nanosecond)
			refused(i + 2)
		}
		mustOpen(t, src, "beta")
		srv.status = nil
		time.Sleep(longest)
		tok := mustOpen(t, src, "alpha")
		srv.status = failingOnly(http.StatusUnauthorized, "alpha")
		src.Invalidate(tok)
		logins := strings.Count(srv.seen(), "alpha")
		refused(logins + 1)
		time.Sleep(waits[0])
		refused(logins + 2)
	})
}

// TestSessionsTokenStrays never counts a request without a tenant among the tenants
// that never opened, which wait after four that the server denied.
func TestSessionsTokenStrays(t *testing.T) {
	src := mustSessions(t, loginConfig(&loginServer{status: failingOnly(http.StatusUnauthorized, "a", "b", "c", "d")}))
	for _, tenant := range []string{"a", "b", "c", "d"} {
		if _, err := tenantToken(t, src, tenant); outcome(err) != "alone" {
			t.Fatalf("token of %s = %v, want it refused alone", tenant, err)
		}
	}
	if _, err := tenantToken(t, src, "alpha"); outcome(err) != "strays" {
		t.Fatalf("token of alpha after four strays = %v, want ErrTooManyLogins", err)
	}
	if tok, err := src.Token(t.Context()); err != nil || tok == nil {
		t.Fatalf("token without a tenant after four strays = %v, %v, want a session", tok, err)
	}
}

// TestSessionsTokenQueued gives up a login that waits for its turn longer than one may
// last, without a wait of its tenant after it, and bounds the whole flight.
func TestSessionsTokenQueued(t *testing.T) {
	for timeout, want := range map[time.Duration]time.Duration{0: wantTimeout, customTimeout: customTimeout} {
		synctest.Test(t, func(t *testing.T) {
			cfg := loginConfig(&loginServer{})
			cfg.Timeout = timeout
			src := mustSessions(t, cfg)
			src.account.turn <- struct{}{}
			start := time.Now()
			if _, err := tenantToken(t, src, "alpha"); !errors.Is(err, ErrTooManyLogins) || time.Since(start) != want {
				t.Fatalf("token of alpha behind a login that hangs = %v after %v, want ErrTooManyLogins after %v", err,
					time.Since(start), want)
			}
			src.account.leave()
			mustOpen(t, src, "alpha")
			if got := src.source("alpha").settings.timeout; got != 3*want || time.Since(start) != want {
				t.Fatalf("bound of the login of alpha = %v, opened after %v, want 3 times %v for its turn, itself and "+
					"its check, opened at once", got, time.Since(start), want)
			}
		})
	}
}

// TestSessionsTokenOneAtATime starts the login of a tenant once another's has ended,
// and with it the login that tells whether the server refuses that tenant alone.
func TestSessionsTokenOneAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refusing := &loginServer{status: failingOnly(http.StatusUnauthorized, "typo")}
		src := mustSessions(t, loginConfig(slowly(refusing, time.Second)))
		start := time.Now()
		var wg sync.WaitGroup
		for _, tenant := range []string{"typo", "alpha"} {
			wg.Go(func() {
				if _, err := tenantToken(t, src, tenant); errors.Is(err, ErrInvalidTenant) != (tenant == "typo") {
					t.Errorf("token of %s = %v, want typo alone refused", tenant, err)
				}
			})
			synctest.Wait()
		}
		wg.Wait()
		if took := time.Since(start); refusing.seen() != "typo - alpha" || took != 3*time.Second {
			t.Fatalf("logins %q of one second each took %v, want typo, its check and alpha within 3s", refusing.seen(),
				took)
		}
	})
}

// TestSessionsSourceLongTimeout bounds a login by the longest three equal steps there
// are when its timeout is longer than one of them.
func TestSessionsSourceLongTimeout(t *testing.T) {
	const want = math.MaxInt64 / 3 * 3
	for _, timeout := range []time.Duration{math.MaxInt64, math.MaxInt64 / 2} {
		cfg := loginConfig(&loginServer{})
		cfg.Timeout = timeout
		if got := mustSessions(t, cfg).source("alpha").settings.timeout; got != want {
			t.Fatalf("bound of a login with a timeout of %v = %v, want %v", timeout, got, time.Duration(want))
		}
	}
}

// TestSessionsTokenAllocs finds an open session without an allocation.
func TestSessionsTokenAllocs(t *testing.T) {
	src := mustSessions(t, loginConfig(&loginServer{}))
	ctx, err := WithTenant(t.Context(), "alpha")
	if err != nil {
		t.Fatalf("WithTenant = %v, want a context", err)
	}
	assertAllocs(t, 0, func() {
		if _, err := src.Token(ctx); err != nil {
			t.Fatalf("token of alpha = %v, want nil", err)
		}
	})
}

// TestSessionsTokenLifetime opens another session 30s before the end of the lifetime of
// the first, which serves until that end while the logins, one every 30s, fail.
func TestSessionsTokenLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{}
		cfg := loginConfig(srv)
		cfg.Lifetime = time.Hour
		src := mustSessions(t, cfg)
		first := mustOpen(t, src, "alpha")
		srv.status = answering(http.StatusBadGateway)
		for _, st := range []struct {
			wait   time.Duration
			logins int
		}{
			{time.Hour - pause - time.Nanosecond, 1}, {time.Nanosecond, 2}, {pause - time.Nanosecond, 2},
		} {
			time.Sleep(st.wait)
			tok, logins := mustOpen(t, src, "alpha"), strings.Count(srv.seen(), "alpha")
			if tok != first || logins != st.logins {
				t.Fatalf("token of alpha before the end of its lifetime = %p after %d logins, want %p after %d", tok,
					logins, first, st.logins)
			}
		}
		time.Sleep(time.Nanosecond)
		const tried = 3
		tok, err := tenantToken(t, src, "alpha")
		if n := strings.Count(srv.seen(), "alpha"); statusOf(err) != http.StatusBadGateway || n != tried {
			t.Fatalf("token of alpha past its lifetime = %p, %v after %d logins, want the 502 after 3", tok, err, n)
		}
		srv.status = nil
		time.Sleep(pause)
		if tok := mustOpen(t, src, "alpha"); tok == first {
			t.Fatalf("token of alpha after another login = %p, want another", tok)
		}
	})
}

// TestSessionsInvalidate drops the session of the tenant whose token the server
// rejected, wherever it is among the others, and no other.
func TestSessionsInvalidate(t *testing.T) {
	src := mustSessions(t, loginConfig(&loginServer{}))
	kept := mustOpen(t, src, "kept")
	const tenants = 8
	for i := range tenants {
		tenant := strconv.Itoa(i)
		rejected := mustOpen(t, src, tenant)
		src.Invalidate(rejected)
		want := "sid=" + tenant + "-" + strconv.Itoa(2*i+3)
		if again := mustOpen(t, src, tenant); again == rejected || again.Value.Reveal() != want {
			t.Fatalf("token of %s after it was rejected = %q, want %s", tenant, again.Value.Reveal(), want)
		}
	}
	src.Invalidate(&Token{})
	if again := mustOpen(t, src, "kept"); again != kept {
		t.Fatalf("token of kept after those of others were rejected = %p, want %p", again, kept)
	}
	atOnce(func() { src.source("kept") })
}

// TestSessionsInvalidateConcurrent seats a tenant once two Invalidate calls have gone
// through the seats: only the lock of these orders the three for the race detector, as
// a sleep does not.
func TestSessionsInvalidateConcurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := mustSessions(t, loginConfig(&loginServer{}))
		alpha := mustOpen(t, src, "alpha")
		go src.Invalidate(alpha)
		time.Sleep(time.Nanosecond)
		go src.Invalidate(alpha)
		time.Sleep(time.Nanosecond)
		mustOpen(t, src, "beta")
	})
}

// TestSessionsInvalidatePaused keeps a rejected session while no login can replace it.
func TestSessionsInvalidatePaused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		srv := &loginServer{}
		src := mustSessions(t, loginConfig(srv))
		alpha := mustOpen(t, src, "alpha")
		srv.status = answering(http.StatusUnauthorized)
		if _, err := tenantToken(t, src, "beta"); statusOf(err) != http.StatusUnauthorized {
			t.Fatalf("token of beta = %v, want the 401", err)
		}
		srv.status = nil
		time.Sleep(refusalWaits()[0] - time.Nanosecond)
		src.Invalidate(alpha)
		if again := mustOpen(t, src, "alpha"); again != alpha {
			t.Fatalf("token of alpha rejected while every login waits = %p, want %p kept", again, alpha)
		}
		time.Sleep(time.Nanosecond)
		src.Invalidate(alpha)
		if again := mustOpen(t, src, "alpha"); again == alpha {
			t.Fatalf("token of alpha rejected after the wait = %p, want another", again)
		}
	})
}

// TestSessionsInvalidatePaced drops the session without a tenant every 30s at most.
func TestSessionsInvalidatePaced(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := loginConfig(&loginServer{})
		cfg.Lifetime = time.Hour
		src := mustSessions(t, cfg)
		src.Invalidate(nextToken(t, src))
		second := nextToken(t, src)
		time.Sleep(pause - time.Nanosecond)
		src.Invalidate(second)
		if again := nextToken(t, src); again != second {
			t.Fatalf("token rejected within 30s of the one before = %p, want %p kept", again, second)
		}
		time.Sleep(time.Nanosecond)
		src.Invalidate(second)
		if again := nextToken(t, src); again == second {
			t.Fatalf("token rejected 30s after the one before = %p, want another", again)
		}
	})
}

// TestSessionsSource keeps 1024 tenants: one more takes the seat of a tenant whose wait
// after a failed login is over, or else of the one named longest ago.
func TestSessionsSource(t *testing.T) {
	const kept = 1024
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		src := mustSessions(t, loginConfig(&loginServer{status: failingOnly(http.StatusUnauthorized, "typo")}))
		mustOpen(t, src, "first")
		mustOpen(t, src, "second")
		for i := range kept - len(src.seats) - 1 {
			mustOpen(t, src, strconv.Itoa(i))
		}
		if _, err := tenantToken(t, src, "typo"); !errors.Is(err, ErrInvalidTenant) {
			t.Fatalf("token of typo = %v, want ErrInvalidTenant", err)
		}
		mustOpen(t, src, "first")
		for _, st := range []struct {
			wait         time.Duration
			tenant, gone string
		}{
			{refusalWaits()[0] - time.Nanosecond, "alpha", "second"},
			{time.Nanosecond, "beta", "typo"},
			{0, "gamma", "0"},
		} {
			time.Sleep(st.wait)
			_, before := src.seats[st.gone]
			mustOpen(t, src, st.tenant)
			if _, after := src.seats[st.gone]; !before || after || len(src.seats) != kept {
				t.Fatalf("%s kept before %s and after it: %t and %t, among %d tenants, want true and false among 1024",
					st.gone, st.tenant, before, after, len(src.seats))
			}
		}
	})
}

// TestSessionsSourceCopies keeps no view of the text that names a tenant, which may be
// a whole request.
func TestSessionsSourceCopies(t *testing.T) {
	src := mustSessions(t, loginConfig(&loginServer{}))
	const request = `{"site":"alpha"}`
	src.source(request[len(`{"site":"`) : len(request)-len(`"}`)])
	start := reflect.ValueOf(request).Pointer()
	for tenant, st := range src.seats {
		login, ok := st.cached.src.(*tenantLogin)
		if !ok {
			t.Fatalf("seat of %q logs in through %T, want a tenantLogin", tenant, st.cached.src)
		}
		if login.tenant != "alpha" || tenant != "alpha" {
			t.Fatalf("seat of %q logs in to %q, want alpha for both", tenant, login.tenant)
		}
		for _, name := range []string{tenant, login.tenant} {
			if reflect.ValueOf(name).Pointer()-start < uintptr(len(request)) {
				t.Fatalf("tenant %q is a view of the request, want a copy", name)
			}
		}
	}
}

// TestSeatRank puts a seat without a live session whose wait after a failed login is
// over before every other, and any other at its last use.
func TestSeatRank(t *testing.T) {
	const used = 7
	src, end := &sequence{}, time.Unix(expiresOn, 1)
	st := &seat{used: used, cached: &CachedSource{src: src, settings: &cacheConfig{
		resume: func(error, time.Time) time.Time { return end }, report: reportTo(nil), timeout: wantTimeout}}}
	check := func(when string, now time.Time, want uint64) {
		t.Helper()
		if got := st.rank(now); got != want {
			t.Errorf("rank %s = %d, want %d", when, got, want)
		}
	}
	check("before a login", end, used)
	src.fail(errSource)
	if _, err := st.cached.Token(t.Context()); !errors.Is(err, errSource) {
		t.Fatalf("token of a failing source = %v, want errSource", err)
	}
	check("within the wait after a failed login", end.Add(-time.Nanosecond), used)
	check("at the end of that wait", end, 0)
	src.fail(nil)
	st.cached.backoff.Reset()
	tok := nextToken(t, st.cached)
	check("after a login", end, used)
	st.cached.backoff.Hold(end)
	check("after a login that failed to replace an open session", end, used)
	st.cached.Invalidate(tok)
	check("after the end of a session that no login replaced", end, 0)
	st.cached.cur.Store(&entry{tok: &Token{Expires: end.Add(time.Second)}})
	check("before the end of the lifetime of a session", end.Add(time.Second-time.Nanosecond), used)
	check("at the end of the lifetime of a session", end.Add(time.Second), 0)
}
