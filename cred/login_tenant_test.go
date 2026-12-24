package cred

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	ctx, err := WithTenant(markedContext(t), tenant)
	if err != nil || !isMarked(ctx) || ctx.Value(tenantKey{}) != tenant {
		t.Fatalf("WithTenant(%q) = %v, %v, want the context of the caller naming it", tenant, ctx, err)
	}
	if ctx, err = WithTenant(markedContext(t), ""); ctx != nil || !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("WithTenant of no name = %v, %v, want ErrInvalidTenant and no context", ctx, err)
	}
}

func TestCheckTenant(t *testing.T) {
	const most = 256
	for _, tenant := range []string{"a", "Società à r.l.", strings.Repeat("x", most), "a\nb"} {
		if err := CheckTenant(tenant); err != nil {
			t.Errorf("CheckTenant(%q) = %v, want nil", tenant, err)
		}
	}
	const want = "cred: invalid tenant: it is not UTF-8 text of 1 to 256 bytes"
	for name, tenant := range map[string]string{
		"empty": "", "257 bytes": strings.Repeat("x", most+1), "not UTF-8": "a\xff",
	} {
		if err := CheckTenant(tenant); err == nil || !errors.Is(err, ErrInvalidTenant) || err.Error() != want {
			t.Errorf("CheckTenant(%s) = %v, want %q", name, err, want)
		}
	}
}

func TestHeldUntil(t *testing.T) {
	now := time.Now()
	held := &heldError{err: errSource, until: now.Add(time.Hour)}
	if held.Error() != errSource.Error() || !errors.Is(held, errSource) {
		t.Fatalf("heldError = %q, want the text of errSource, matched by errors.Is", held)
	}
	for name, tc := range map[string]struct {
		err  error
		want time.Time
	}{
		"held":         {fmt.Errorf("wrapped: %w", held), now.Add(time.Hour)},
		"held no more": {&heldError{err: errSource}, time.Time{}},
		"failure":      {errSource, now.Add(pause)},
	} {
		if got := heldUntil(tc.err, now); !got.Equal(tc.want) {
			t.Errorf("%s: heldUntil = %v, want %v", name, got, tc.want)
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
		if own := heldUntil(err, now).Sub(now); own > 0 {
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

// runLogins runs steps through one account under a fake clock.
func runLogins(t *testing.T, steps []loginStep) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		srv := &loginServer{}
		a, logins := accountOf(t, srv), map[string]*tenantLogin{}
		for i, st := range steps {
			if st.status != nil {
				srv.status = st.status
			}
			time.Sleep(st.wait)
			if logins[st.tenant] == nil {
				logins[st.tenant] = &tenantLogin{account: a, tenant: st.tenant}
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

// TestTenantLoginTokenRefusedAlone holds no other tenant back for one the server
// refuses alone, be it the first of all, and has that one wait 2 minutes, then from 32
// up to 256.
func TestTenantLoginTokenRefusedAlone(t *testing.T) {
	waits := refusalWaits()
	again := make([]loginStep, len(waits)-1)
	for i := range again {
		again[i] = loginStep{wait: waits[i], tenant: "typo", want: "alone typo alpha " + waits[i+1].String()}
	}
	runLogins(t, slices.Concat([]loginStep{
		{status: failingOnly(http.StatusUnauthorized, "typo", "gone"), tenant: "typo", want: "alone typo - 2m0s"},
		{tenant: "gone", want: "alone gone - 2m0s"},
		{tenant: "alpha", want: "open alpha"},
	}, again, []loginStep{
		{status: answering(http.StatusOK), tenant: "typo", want: "open typo"},
		{status: failingOnly(http.StatusUnauthorized, "typo"), tenant: "typo", want: "alone typo alpha 2m0s"},
		{tenant: "beta", want: "open beta"},
	}))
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
		{tenant: "typo2", want: "alone typo2 alpha 2m0s"},
		{tenant: "gone", want: "alone gone alpha 2m0s"},
		{tenant: "typo1", want: "alone typo1 alpha 32m0s"},
		{tenant: "typo2", want: "held strays"},
		{tenant: "gone", want: "alone gone alpha 32m0s"},
	}, afterWait(pause, "beta", "strays", "open beta"), []loginStep{
		{tenant: "alpha", want: "open alpha"},
		{tenant: "slow2", want: "429 slow2 alpha 2m0s"},
	}, afterWait(pause, "typo3", "strays", "alone typo3 alpha 2m0s"), []loginStep{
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
		{status: answering(http.StatusTooManyRequests), tenant: "a", want: "429 a -"},
	}, afterWait(2*limited, "a", "429", "429 a")))
}

// TestTenantLoginTokenProven takes no tenant that failed since it opened as proof of
// the credentials, and does not blame a tenant alone without such a proof.
func TestTenantLoginTokenProven(t *testing.T) {
	const first = 2 * time.Minute
	runLogins(t, []loginStep{
		{tenant: "a", want: "open a"},
		{tenant: "b", want: "open b"},
		{status: failingOnly(http.StatusUnauthorized, "a", "b"), tenant: "b", want: "401 b a 2m0s"},
		{tenant: "c", want: "held 401"},
		{status: failingOnly(http.StatusUnauthorized, "a", "b", "typo"), wait: first, tenant: "typo",
			want: "alone typo - 2m0s"},
		{tenant: "c", want: "open c"},
	})
	down := func(tenant string) int {
		switch tenant {
		case "a":
			return http.StatusBadGateway
		case "typo", "gone":
			return http.StatusUnauthorized
		}
		return http.StatusOK
	}
	runLogins(t, []loginStep{
		{tenant: "a", want: "open a"},
		{status: down, tenant: "typo", want: "401 typo a 2m0s"},
		{tenant: "gone", want: "alone gone - 2m0s"},
		{tenant: "c", want: "open c"},
	})
}

// TestTenantLoginTokenOutage keeps for 30s the one tenant waiting whose login gets no
// answer, or one that says nothing of the credentials, and logs in to no other.
func TestTenantLoginTokenOutage(t *testing.T) {
	for want, status := range map[string]int{
		"unanswered a 30s": 0, "503 a 30s": http.StatusServiceUnavailable,
	} {
		runLogins(t, []loginStep{
			{status: failingOnly(status, "a"), tenant: "a", want: want},
			{tenant: "b", want: "open b"},
			{tenant: "a", want: want},
		})
	}
}

// TestTenantLoginTokenApart counts the refusals in a row, those of the account and
// those of a tenant, over the outages and the limits between them.
func TestTenantLoginTokenApart(t *testing.T) {
	refused, waits := answering(http.StatusUnauthorized), refusalWaits()
	down, limited := answering(http.StatusBadGateway), answering(http.StatusTooManyRequests)
	runLogins(t, slices.Concat([]loginStep{
		{status: refused, tenant: "a", want: "401 a - 2m0s"},
		{status: down, tenant: "b", want: "502 b 30s"},
		{status: refused, tenant: "c", want: "401 c 2m0s"},
		{status: down, tenant: "d", want: "held 401"},
	}, afterWait(waits[0], "e", "401", "502 e 30s"), []loginStep{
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

// TestTenantLoginTokenLimitedAlone has a tenant alone answered with 429 wait 2 minutes
// each time, and no other.
func TestTenantLoginTokenLimitedAlone(t *testing.T) {
	const wait = 2 * time.Minute
	runLogins(t, []loginStep{
		{status: failingOnly(http.StatusTooManyRequests, "a"), tenant: "alpha", want: "open alpha"},
		{tenant: "a", want: "429 a alpha 2m0s"},
		{tenant: "alpha", want: "open alpha"},
		{wait: wait, tenant: "a", want: "429 a alpha 2m0s"},
		{wait: wait, tenant: "a", want: "429 a alpha 2m0s"},
		{tenant: "beta", want: "open beta"},
	})
}

// TestTenantLoginTokenLimited holds every login back for 1s after one answered with 429
// that no other vouches for and twice as long after each further one, 256 minutes at
// most, until a login opens.
func TestTenantLoginTokenLimited(t *testing.T) {
	limited := answering(http.StatusTooManyRequests)
	steps := []loginStep{{status: limited, tenant: "a", want: "429 a -"}}
	n := 0
	for wait := 2 * time.Second; wait < 2*longest; wait *= 2 {
		name := "b" + strconv.Itoa(n)
		steps = append(steps, afterWait(min(wait, longest), name, "429", "429 "+name)...)
		n++
	}
	runLogins(t, slices.Concat(steps, []loginStep{
		{status: answering(http.StatusOK), wait: longest, tenant: "c", want: "open c"},
		{status: failingOnly(http.StatusBadGateway, "c"), tenant: "c", want: "502 c 30s"},
		{status: limited, tenant: "d", want: "429 d"},
	}, afterWait(time.Second, "e", "429", "429 e"), afterWait(2*time.Second, "f", "429", "429 f")))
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

// TestTenantLoginTokenCanceled ends the wait for a turn with the context.
func TestTenantLoginTokenCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		login := &tenantLogin{account: accountOf(t, nil), tenant: "alpha"}
		login.account.turn <- struct{}{}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		tok, err := login.Token(ctx)
		if took := time.Since(start); tok != nil || !errors.Is(err, ErrTooManyLogins) || took != time.Second {
			t.Fatalf("token under a context of 1s = %v, %v after %v; want none, ErrTooManyLogins after 1s", tok, err,
				took)
		}
	})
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
	srv.status = answering(http.StatusUnauthorized)
	check(known, "401", http.StatusUnauthorized, "cred: login: "+refused)
	check(known, "401", http.StatusUnauthorized, held)
}

// stuckHandler is a slog.Handler whose records wait for release.
type stuckHandler struct {
	slog.Handler

	release chan struct{}
}

func (stuckHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h stuckHandler) Handle(context.Context, slog.Record) error {
	<-h.release
	return nil
}

// TestTenantLoginTokenLog logs a failed login after its turn, so that a log that does
// not return holds back no other tenant.
func TestTenantLoginTokenLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, release := &loginServer{status: failingOnly(http.StatusUnauthorized, "typo")}, make(chan struct{})
		a := accountOf(t, srv)
		a.log = slog.New(stuckHandler{Handler: slog.DiscardHandler, release: release})
		ended := make(chan error, 1)
		go func() {
			_, err := (&tenantLogin{account: a, tenant: "typo"}).Token(t.Context())
			ended <- err
		}()
		synctest.Wait()
		if n := len(ended); n != 0 {
			t.Fatal("token of typo returned before its record was handled, want it waiting for the log")
		}
		start := time.Now()
		_, err := (&tenantLogin{account: a, tenant: "alpha"}).Token(t.Context())
		if took := time.Since(start); err != nil || took != 0 {
			t.Fatalf("token of alpha during a log that does not return = %v after %v, want nil at once", err, took)
		}
		close(release)
		if err := <-ended; !errors.Is(err, ErrInvalidTenant) {
			t.Fatalf("token of typo = %v, want ErrInvalidTenant", err)
		}
	})
}

// traffic is a fake server under logins picked at random: status gives the status of
// each one that reaches it, and check looks at the outcome of each one asked for.
type traffic struct {
	status func(tenant string) int
	check  func(t *testing.T, tenant string, err error)
}

// dice returns a function that draws a number below its argument, 256 at most, the same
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

// runTraffic asks for logins of tenants, one a minute on average, of a new account and
// of the traffic that start returns, for each of some seeds.
func runTraffic(t *testing.T, tenants []string, start func(roll func(n int) int) traffic) {
	t.Helper()
	const seeds, logins, seconds = 24, 1500, 120
	for seed := range byte(seeds) {
		synctest.Test(t, func(t *testing.T) {
			roll := dice(t, seed)
			run := start(roll)
			a, all := accountOf(t, &loginServer{status: run.status}), make([]*tenantLogin, len(tenants))
			for i, tenant := range tenants {
				all[i] = &tenantLogin{account: a, tenant: tenant}
			}
			for range logins {
				time.Sleep(time.Duration(roll(seconds)) * time.Second)
				l := all[roll(len(all))]
				_, err := l.Token(t.Context())
				run.check(t, l.tenant, err)
			}
		})
	}
}

// TestTenantLoginTokenRefusals bounds the refusals of an account to four in any 30
// minutes, whatever tenant is asked for and whatever failure comes between them.
func TestTenantLoginTokenRefusals(t *testing.T) {
	const most = 4
	failures := []int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusForbidden,
		http.StatusTooManyRequests, http.StatusBadGateway, 0}
	runTraffic(t, []string{"a", "b", "c", "d", "e", "f"}, func(roll func(n int) int) traffic {
		var refused []time.Time
		closest := 24 * time.Hour
		return traffic{
			status: func(string) int {
				status := failures[roll(len(failures))]
				if status == http.StatusUnauthorized || status == http.StatusForbidden {
					refused = append(refused, time.Now())
					if n := len(refused); n > most {
						closest = min(closest, refused[n-1].Sub(refused[n-1-most]))
					}
				}
				return status
			},
			check: func(t *testing.T, tenant string, err error) {
				t.Helper()
				if closest <= 30*time.Minute {
					t.Fatalf("login of %s = %v: five refusals within %v, want four in 30 minutes at most", tenant, err,
						closest)
				}
			},
		}
	})
}

// TestTenantLoginTokenOthers never holds back a tenant that has opened while the server
// refuses, limits or leaves without an answer the tenants that never did.
func TestTenantLoginTokenOthers(t *testing.T) {
	failures := []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusBadGateway, 0}
	runTraffic(t, []string{"good1", "good2", "a", "b", "c", "d", "e", "f"}, func(roll func(n int) int) traffic {
		opened := map[string]bool{}
		return traffic{
			status: func(tenant string) int {
				if strings.HasPrefix(tenant, "good") {
					return http.StatusOK
				}
				return failures[roll(len(failures))]
			},
			check: func(t *testing.T, tenant string, err error) {
				t.Helper()
				if opened[tenant] && err != nil {
					t.Fatalf("login of %s, which has opened = %v, want nil", tenant, err)
				}
				opened[tenant] = err == nil
			},
		}
	})
}
