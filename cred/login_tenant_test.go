package cred

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWithTenant(t *testing.T) {
	const tenant = "Società à r.l."
	ctx, err := WithTenant(context.WithValue(markedContext(t), tenantKey{}, "other"), tenant)
	if err != nil || !endsWithMark(ctx) || ctx.Value(tenantKey{}) != tenant {
		t.Fatalf("WithTenant(%q) = %v, %v, want the context of the caller naming it", tenant, ctx, err)
	}
	if ctx, err = WithTenant(markedContext(t), ""); ctx != nil || !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("WithTenant of no name = %v, %v, want ErrInvalidTenant and no context", ctx, err)
	}
}

func TestCheckTenant(t *testing.T) {
	const most = 256
	for _, tenant := range []string{" ", "Società à r.l.", strings.Repeat("x", most), "\na"} {
		if err := CheckTenant(tenant); err != nil {
			t.Errorf("CheckTenant(%q) = %v, want nil", tenant, err)
		}
	}
	const want = "cred: invalid tenant: it is not UTF-8 text of 1 to 256 bytes"
	for name, tenant := range map[string]string{
		"empty": "", "257 bytes": "\u00e9" + strings.Repeat("x", most-1), "not UTF-8": "a\xff",
		"257 with a slash": strings.Repeat("x", most) + "/", "257 with a pad": strings.Repeat("x", most) + "=",
	} {
		if err := CheckTenant(tenant); err == nil || !errors.Is(err, ErrInvalidTenant) || err.Error() != want {
			t.Errorf("CheckTenant(%s) = %v, want %q", name, err, want)
		}
	}
}

// verdict tells of a login that ended with err its outcome, then the logins that the
// server saw for it, or held before the outcome when there is none, then how long its
// tenant alone waits after it, if at all.
func verdict(err error, seen []string) string {
	words := slices.Insert(seen, 0, outcome(err))
	if len(seen) == 0 {
		words = slices.Insert(words, 0, "held")
	}
	if now := time.Now(); err != nil {
		if own := heldUntil(err, now, 0).Sub(now); own > 0 {
			words = append(words, own.String())
		}
	}
	return strings.Join(words, " ")
}

// loginStep is a login of tenant after a wait and its verdict; a status is that of the
// server from then on.
type loginStep struct {
	status       func(tenant string) int
	wait         time.Duration
	tenant, want string
}

// loginTime is how long the server takes to answer a login of runLogins, so that a wait
// counted from the start of one falls short.
const loginTime = 2 * time.Second

// runLogins runs steps through one account under a fake clock.
func runLogins(t *testing.T, steps []loginStep) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Nanosecond) // the clock of a bubble starts on a whole second
		srv := &loginServer{}
		a, logins := accountOf(t, slowly(srv, loginTime)), map[string]*tenantLogin{}
		for i, st := range steps {
			if st.status != nil {
				srv.status = st.status
			}
			time.Sleep(st.wait)
			if logins[st.tenant] == nil {
				logins[st.tenant] = &tenantLogin{account: a, tenant: st.tenant, opened: st.tenant == ""}
			}
			before := len(strings.Fields(srv.seen()))
			_, err := logins[st.tenant].Token(t.Context())
			if got := verdict(err, strings.Fields(srv.seen())[before:]); got != st.want {
				t.Fatalf("step %d: login of %s = %q with %v, want %q", i, st.tenant, got, err, st.want)
			}
		}
	})
}

// afterWait returns the steps that try tenant in the last nanosecond of wait, when it
// is held with the outcome cause, and at its end, with the verdict want.
func afterWait(wait time.Duration, tenant, cause, want string) []loginStep {
	return []loginStep{
		{wait: wait - time.Nanosecond, tenant: tenant, want: "held " + cause},
		{wait: time.Nanosecond, tenant: tenant, want: want},
	}
}

// TestTenantLoginTokenStrays lets the server deny alone four tenants that never opened
// at once and one more every 30s, past which only one that has opened does not wait.
func TestTenantLoginTokenStrays(t *testing.T) {
	denying := func(tenant string) int {
		switch strings.TrimRight(tenant, "0123456789") {
		case "typo", "gone":
			return http.StatusBadRequest
		case "slow":
			return http.StatusTooManyRequests
		}
		return http.StatusOK
	}
	runLogins(t, slices.Concat([]loginStep{
		{status: answering(http.StatusOK), tenant: "gone", want: "open gone"},
		{tenant: "alpha", want: "open alpha"},
		{status: denying, tenant: "typo1", want: "alone typo1 alpha 2m0s"},
		{tenant: "slow1", want: "429 slow1 alpha 2m0s"},
		{wait: time.Nanosecond, tenant: "typo2", want: "alone typo2 alpha 2m0s"},
		{tenant: "gone", want: "alone gone alpha 2m0s"},
		{tenant: "typo1", want: "alone typo1 alpha 32m0s"},
		{tenant: "typo2", want: "held strays"},
		{tenant: "gone", want: "alone gone alpha 32m0s"},
	}, afterWait(pause-10*loginTime-time.Nanosecond, "beta", "strays", "open beta"), []loginStep{
		{tenant: "alpha", want: "open alpha"},
		{tenant: "slow2", want: "429 slow2 alpha 2m0s"},
	}, afterWait(pause-4*loginTime, "typo3", "strays", "alone typo3 alpha 2m0s"), []loginStep{
		{wait: 2 * pause, tenant: "typo9", want: "alone typo9 alpha 2m0s"},
		{tenant: "typo10", want: "alone typo10 alpha 2m0s"},
		{tenant: "typo11", want: "held strays"},
		{wait: time.Hour, tenant: "typo4", want: "alone typo4 alpha 2m0s"},
		{tenant: "typo5", want: "alone typo5 alpha 2m0s"},
		{tenant: "typo6", want: "alone typo6 alpha 2m0s"},
		{tenant: "typo7", want: "alone typo7 alpha 2m0s"},
		{tenant: "typo8", want: "held strays"},
	}))
	unproven := func(tenant string) int {
		if tenant == "alpha" {
			return http.StatusBadGateway
		}
		return denying(tenant)
	}
	runLogins(t, []loginStep{
		{tenant: "alpha", want: "open alpha"},
		{status: denying, tenant: "typo1", want: "alone typo1 alpha 2m0s"},
		{tenant: "typo2", want: "alone typo2 alpha 2m0s"},
		{tenant: "typo3", want: "alone typo3 alpha 2m0s"},
		{status: unproven, tenant: "typo4", want: "400 typo4 alpha 2m0s"},
		{status: denying, tenant: "alpha", want: "open alpha"},
		{tenant: "typo5", want: "alone typo5 alpha 2m0s"},
		{tenant: "typo6", want: "held strays"},
	})
}

// TestTenantLoginTokenRefusedAccount spaces out the logins of refused credentials,
// which hold every tenant back after the second refusal that no login vouches for.
func TestTenantLoginTokenRefusedAccount(t *testing.T) {
	waits := refusalWaits()
	later := make([][]loginStep, len(waits))
	for i, wait := range waits {
		name := "c" + strconv.Itoa(i)
		later[i] = afterWait(wait, name, "401", "401 "+name+" 2m0s")
	}
	runLogins(t, slices.Concat([]loginStep{
		{status: answering(http.StatusUnauthorized), tenant: "a", want: "401 a - 2m0s"},
		{tenant: "b", want: "401 b 2m0s"},
	}, slices.Concat(later...)))
}

// TestTenantLoginTokenDenied keeps a tenant whose own login the server denied waiting
// as long again after a wait of every login, 2 minutes at most, unless another opens
// first.
func TestTenantLoginTokenDenied(t *testing.T) {
	const first, limited = 2 * time.Minute, 2 * time.Second
	refused := []loginStep{
		{status: answering(http.StatusForbidden), tenant: "a", want: "403 a - 2m0s"},
		{tenant: "b", want: "403 b 2m0s"},
	}
	runLogins(t, slices.Concat(refused, afterWait(2*first, "a", "403", "403 a 32m0s"),
		afterWait(refusalWaits()[1]+first, "b", "403", "403 b 32m0s")))
	runLogins(t, slices.Concat(refused, []loginStep{
		{status: answering(http.StatusOK), wait: first, tenant: "a", want: "held 403"},
		{tenant: "c", want: "open c"},
		{tenant: "a", want: "open a"},
		{status: answering(http.StatusForbidden), tenant: "b", want: "403 b a 32m0s"},
	}, afterWait(first, "a", "403", "403 a c 2m0s")))
	runLogins(t, slices.Concat([]loginStep{
		{status: answering(http.StatusOK), tenant: "a", want: "open a"},
		{status: answering(http.StatusTooManyRequests), tenant: "a", want: "429 a -"},
	}, afterWait(limited, "b", "429", "429 b"), afterWait(4*limited, "a", "429", "429 a"),
		afterWait(8*limited, "b", "429", "429 b")))
	runLogins(t, slices.Concat([]loginStep{
		{status: answering(http.StatusTooManyRequests), tenant: "a", want: "429 a -"},
	}, afterWait(2*limited, "a", "429", "429 a")))
	runLogins(t, slices.Concat(refused, []loginStep{
		{status: answering(http.StatusBadGateway), wait: first, tenant: "c", want: "502 c 30s"},
	}, afterWait(first-loginTime, "a", "403", "502 a 30s"), []loginStep{
		{status: answering(http.StatusForbidden), tenant: "c", want: "403 c 2m0s"},
	}, afterWait(refusalWaits()[1]+first, "a", "403", "403 a 32m0s")))
}

// TestTenantLoginTokenApart counts the refusals in a row, those of the account and
// those of a tenant, over the outages and the limits between them.
func TestTenantLoginTokenApart(t *testing.T) {
	refused, waits := answering(http.StatusUnauthorized), refusalWaits()
	down, limited := answering(http.StatusBadGateway), answering(http.StatusTooManyRequests)
	runLogins(t, slices.Concat([]loginStep{
		{status: refused, tenant: "a", want: "401 a - 2m0s"},
		{status: down, tenant: "b", want: "502 b 30s"},
		{want: "502 - 30s"},
		{status: refused, tenant: "c", want: "401 c 2m0s"},
		{status: down, want: "held 401"},
	}, afterWait(waits[0], "b", "401", "502 b 30s"), []loginStep{
		{status: refused, tenant: "f", want: "401 f 2m0s"},
		{status: limited, tenant: "g", want: "held 401"},
	}, afterWait(waits[1], "h", "401", "429 h"), []loginStep{
		{status: refused, tenant: "i", want: "held 429"},
	}, afterWait(waits[2], "j", "429", "401 j 2m0s"), afterWait(waits[2], "k", "401", "401 k 2m0s")))
	runLogins(t, []loginStep{
		{status: failingOnly(http.StatusUnauthorized, "a"), tenant: "a", want: "alone a - 2m0s"},
		{status: failingOnly(http.StatusBadGateway, "a"), tenant: "a", want: "502 a 30s"},
		{status: failingOnly(http.StatusTooManyRequests, "a"), tenant: "a", want: "429 a - 2m0s"},
		{status: failingOnly(http.StatusUnauthorized, "a"), tenant: "a", want: "alone a - 32m0s"},
	})
}

// TestTenantLoginTokenLimitedAlone has the login without a tenant, alone answered with
// 429, wait 2 minutes each time, and no other.
func TestTenantLoginTokenLimitedAlone(t *testing.T) {
	const wait = 2 * time.Minute
	runLogins(t, []loginStep{
		{status: failingOnly(http.StatusTooManyRequests, ""), tenant: "alpha", want: "open alpha"},
		{want: "429 - alpha 2m0s"},
		{tenant: "alpha", want: "open alpha"},
		{wait: wait, want: "429 - alpha 2m0s"},
		{wait: wait, want: "429 - alpha 2m0s"},
		{tenant: "beta", want: "open beta"},
		{status: failingOnly(http.StatusUnauthorized, ""), wait: wait, want: "alone - beta 2m0s"},
	})
}

// TestTenantLoginTokenLimited holds every login back for 1s after one answered with 429
// that no other vouches for and twice as long after each further one, 256 minutes at
// most, until a login opens, not until one is refused or meets an outage.
func TestTenantLoginTokenLimited(t *testing.T) {
	limited := answering(http.StatusTooManyRequests)
	steps := []loginStep{{status: limited, tenant: "a", want: "429 a -"}}
	n := 0
	for wait := 2 * time.Second; wait < 2*longest; wait *= 2 {
		name := "b" + strconv.Itoa(n)
		steps = append(steps, afterWait(min(wait, longest), name, "429", "429 "+name)...)
		n++
	}
	steps = append(steps, []loginStep{
		{status: answering(http.StatusUnauthorized), wait: longest, tenant: "r", want: "401 r 2m0s"},
		{status: limited, tenant: "s", want: "429 s"},
		{status: answering(http.StatusOK), wait: longest - time.Nanosecond, tenant: "c", want: "held 429"},
	}...)
	runLogins(t, slices.Concat(steps, []loginStep{
		{wait: time.Nanosecond, tenant: "c", want: "open c"},
		{status: failingOnly(http.StatusBadGateway, "c"), tenant: "c", want: "502 c 30s"},
		{status: limited, tenant: "d", want: "429 d"},
	}, afterWait(time.Second, "e", "429", "429 e"), []loginStep{
		{status: answering(http.StatusBadGateway), wait: 2 * time.Second, tenant: "f", want: "502 f 30s"},
		{status: limited, tenant: "g", want: "429 g"},
	}, afterWait(4*time.Second, "h", "429", "429 h")))
}

// TestTenantLoginTokenLimitedRefused waits after a 429 no less than after a refusal in
// its place, as those before it may have locked the account.
func TestTenantLoginTokenLimitedRefused(t *testing.T) {
	refused, limited, waits := answering(http.StatusUnauthorized), answering(http.StatusTooManyRequests), refusalWaits()
	runLogins(t, slices.Concat([]loginStep{
		{status: refused, tenant: "a", want: "401 a - 2m0s"},
		{status: limited, tenant: "b", want: "429 b"},
	}, afterWait(waits[0], "c", "429", "429 c"), []loginStep{
		{status: refused, wait: 2 * waits[0], tenant: "d", want: "401 d 2m0s"},
		{status: limited, wait: waits[0], tenant: "e", want: "429 e"},
	}, afterWait(waits[1], "f", "429", "429 f")))
}

// TestTenantLoginTokenCanceled ends the wait for a turn with the context, and has no
// login to log.
func TestTenantLoginTokenCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		login := &tenantLogin{account: accountOf(t, nil), tenant: "alpha"}
		login.account.turn <- struct{}{}
		ctx, cancel := context.WithTimeout(markedContext(t), time.Second)
		defer cancel()
		start := time.Now()
		tok, err := login.Token(ctx)
		var held *heldError
		if took := time.Since(start); tok != nil || !errors.Is(err, ErrTooManyLogins) || took != time.Second ||
			!errors.As(err, &held) || len(held.failed) != 0 {
			t.Fatalf("token under a context of 1s = %v, %v after %v; want none, ErrTooManyLogins after 1s with no "+
				"login to log", tok, err, took)
		}
	})
}

// TestTenantLoginTokenElsewhere has a tenant whose client fails with the wait of
// another login wait its own 30s.
func TestTenantLoginTokenElsewhere(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		cause := &heldError{err: ErrTooManyLogins, until: now.Add(time.Hour)}
		a := accountOf(t, roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, cause }))
		_, err := (&tenantLogin{account: a, tenant: "a"}).Token(t.Context())
		if wait := heldUntil(err, now, time.Second).Sub(now); !errors.Is(err, cause) || wait != pause {
			t.Fatalf("login through a client that fails with %v = %v, held %v, want 30s", cause, err, wait)
		}
	})
}

// TestHeldUntil waits 30s after a refresh that fails though no login did, such as that
// of a session over before its answer arrives, also when the one before ends sooner.
func TestHeldUntil(t *testing.T) {
	now := time.Now()
	if wait := heldUntil(errRefreshedExpired, now, time.Second).Sub(now); wait != pause {
		t.Fatalf("wait after %v = %v, want 30s", errRefreshedExpired, wait)
	}
}

// TestTenantLoginTokenErrors tells why a login failed, its cause matchable.
func TestTenantLoginTokenErrors(t *testing.T) {
	const (
		refused = "oauth2: status 401"
		alone   = "cred: login: cred: invalid tenant: the server refuses it alone: " + refused
		held    = "cred: login: every login waits after a failed one: " + refused
		strays  = "cred: login: cred: too many logins before it: a tenant that never opened waits after some that " +
			"the server denied"
	)
	srv := &loginServer{status: failingOnly(http.StatusUnauthorized, "typo")}
	a := accountOf(t, srv)
	typo, other := &tenantLogin{account: a, tenant: "typo"}, &tenantLogin{account: a, tenant: "other"}
	known := &tenantLogin{account: a, tenant: "known", opened: true}
	check := func(login *tenantLogin, ended string, status int, text string) {
		t.Helper()
		_, err := login.Token(t.Context())
		if got := outcome(err); got != ended || statusOf(err) != status || err.Error() != text {
			t.Fatalf("token of %s = %s with %v, want %s with %q", login.tenant, got, err, ended, text)
		}
	}
	const most = 4
	for range most {
		check(typo, "alone", http.StatusUnauthorized, alone)
	}
	check(other, "strays", 0, strays)
	srv.status = answering(http.StatusBadGateway)
	check(known, "502", http.StatusBadGateway, "cred: login: oauth2: status 502")
	srv.status = answering(http.StatusUnauthorized)
	check(known, "401", http.StatusUnauthorized, "cred: login: "+refused)
	check(other, "401", http.StatusUnauthorized, held)
}

// dice returns a function that draws numbers below its argument, 256 at most, the same
// ones for the same seed.
func dice(t *testing.T, seed byte) func(n int) int {
	t.Helper()
	src := rand.NewChaCha8([32]byte{seed})
	return func(n int) int {
		var b [1]byte
		if _, err := src.Read(b[:]); err != nil {
			t.Fatalf("Read = %v, want a random byte", err)
		}
		return int(b[0]) % n
	}
}

// failuresOf returns a status function that fails every login in a way that roll picks,
// and one that returns the shortest time in which the first refused five.
func failuresOf(roll func(n int) int) (status func(tenant string) int, closest func() time.Duration) {
	const most = 4
	failures := []int{
		http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway, 0,
	}
	var refused []time.Time
	shortest := 24 * time.Hour
	status = func(string) int {
		picked := failures[roll(len(failures))]
		if picked == http.StatusUnauthorized || picked == http.StatusForbidden {
			refused = append(refused, time.Now())
			if n := len(refused); n > most {
				shortest = min(shortest, refused[n-1].Sub(refused[n-1-most]))
			}
		}
		return picked
	}
	return status, func() time.Duration { return shortest }
}

// TestTenantLoginTokenRefusals bounds the refusals of an account whose tenants opened,
// and open no more, to four in any 30 minutes, whichever tenant is asked for and
// whatever failure comes between them.
func TestTenantLoginTokenRefusals(t *testing.T) {
	const seeds, tenants, logins, seconds = 24, 6, 1500, 120
	for seed := range byte(seeds) {
		synctest.Test(t, func(t *testing.T) {
			roll, srv := dice(t, seed), &loginServer{}
			a, all := accountOf(t, srv), make([]*tenantLogin, tenants)
			for i := range all {
				all[i] = &tenantLogin{account: a, tenant: strconv.Itoa(i)}
				if _, err := all[i].Token(t.Context()); err != nil {
					t.Fatalf("login of %d = %v, want a session", i, err)
				}
			}
			status, closest := failuresOf(roll)
			srv.status = status
			for range logins {
				time.Sleep(time.Duration(roll(seconds)) * time.Second)
				if _, err := all[roll(tenants)].Token(t.Context()); err == nil || closest() <= 30*time.Minute {
					t.Fatalf("login = %v after five refusals in %v, want four in 30 minutes at most", err, closest())
				}
			}
		})
	}
}
