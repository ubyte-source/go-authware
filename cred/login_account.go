package cred

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/retry"
)

// maxQueue bounds the logins that wait for their turn.
const maxQueue = 1024

// maxStrays is how many tenants that never opened the server may refuse or limit alone
// at once, and one more every retry.After, before the others that never did wait: each
// costs the server two logins.
const maxStrays = 4

// account runs the logins of one set of credentials one at a time. It makes all of them
// wait after failures that may be those of the credentials, so that no refusals lock
// these out.
type account struct {
	logins  *loginEndpoint
	log     *slog.Logger
	timeout time.Duration
	// queue holds the logins that wait for turn, and turn the one that runs.
	queue, turn chan struct{}
	// backoff keeps every login waiting after the failure cause.
	backoff retry.Backoff

	// Only the holder of turn uses the fields below. lag is how much longer than backoff a
	// tenant whose own login the server denied waits, so that another can open first.
	cause error
	lag   time.Duration
	// proven lists the tenants whose login vouches for the credentials: those that opened
	// and have not failed since, the last to open at the end.
	proven []string
	// strays lies ahead of now by retry.After for each new tenant denied alone.
	strays time.Time
	// limit is the wait after the last 429 and refusals counts the refusals in a row; a
	// login that opens zeroes both.
	limit    time.Duration
	refusals int
}

// newAccount returns the account of e, whose logins take timeout at most and report
// their failures to log. Until a tenant opens, the login without one vouches for the
// credentials; refusals leaves one out, as a server that needs a tenant refuses that.
func newAccount(e *loginEndpoint, log *slog.Logger, timeout time.Duration) *account {
	return &account{
		logins:   e,
		log:      log,
		timeout:  timeout,
		queue:    make(chan struct{}, maxQueue),
		turn:     make(chan struct{}, 1),
		proven:   []string{""},
		refusals: -1,
	}
}

// take waits for the turn of a login, at most for the timeout of one, and reports
// whether it came; a full queue refuses the wait.
func (a *account) take(ctx context.Context) bool {
	select {
	case a.queue <- struct{}{}:
		defer func() { <-a.queue }()
	default:
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	select {
	case a.turn <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (a *account) leave() { <-a.turn }

// try opens a session of tenant and records what the outcome says of the credentials:
// one that opens proves them good, a limit makes every login wait, and refusals in a
// row do for their refusalWait.
func (a *account) try(ctx context.Context, tenant string) (*Token, error) {
	tok, err := a.logins.login(ctx, tenant)
	a.proven = slices.DeleteFunc(a.proven, func(name string) bool { return name == tenant })
	switch {
	case err == nil:
		a.proven = append(a.proven[max(0, len(a.proven)+1-maxSessions):], tenant)
		a.refusals, a.limit = 0, 0
		a.backoff.Reset()
	case isLimit(err):
		a.limit = min(max(limitWait, a.limit<<1, refusalWait(a.refusals)), longestWait)
		a.hold(err, a.limit)
	case isRefusal(err):
		a.hold(err, refusalWait(a.refusals))
		a.refusals++
	}
	return tok, err
}

// maxLag bounds the lag of an account.
const maxLag = 2 * time.Minute

// hold keeps every login waiting for wait because of cause, or for the rest of the wait
// before it, with its cause, when that one ends later.
func (a *account) hold(cause error, wait time.Duration) {
	until := time.Now().Add(wait)
	if a.backoff.Waiting(until) {
		return
	}
	a.cause, a.lag = cause, min(wait, maxLag)
	a.backoff.Hold(until)
}

// failedLogin is a login that failed, for the log.
type failedLogin struct {
	tenant string
	err    error
}

// vouch logs in to the last of the proven tenants and reports whether it opens, which
// says that the credentials are good; failed holds that login when it does not.
func (a *account) vouch(ctx context.Context) (good bool, failed []failedLogin) {
	if len(a.proven) == 0 {
		return false, nil
	}
	tenant := a.proven[len(a.proven)-1]
	if _, err := a.try(ctx, tenant); err != nil {
		return false, []failedLogin{{tenant: tenant, err: err}}
	}
	return true, nil
}

// stray counts a tenant that never opened and was denied alone at now.
func (a *account) stray(now time.Time) {
	a.strays = now.Add(max(a.strays.Sub(now), 0) + retry.After)
}

// crowded reports whether a tenant that never opened waits at now after the strays.
func (a *account) crowded(now time.Time) bool {
	return a.strays.Sub(now) > (maxStrays-1)*retry.After
}

// The waits after refusals in a row: firstWait after one, and after more of them
// baseWait doubled for every two, longestWait at most. A third refusal is thus followed
// by over 30 minutes, and the waits come to outlast a lockout that each login prolongs.
const (
	firstWait   = 2 * time.Minute
	baseWait    = 16 * time.Minute
	doublings   = 4
	longestWait = baseWait << doublings
)

// refusalWait returns the wait after n refusals in a row.
func refusalWait(n int) time.Duration {
	switch {
	case n < 1:
		return 0
	case n == 1:
		return firstWait
	}
	return baseWait << min(n>>1, doublings)
}

// limitWait is the wait after a first login answered with 429, unless a refusal in its
// place would bring a longer one; each further 429 doubles it, up to longestWait.
const limitWait = time.Second

// isLimit reports whether err is an answer with 429, which a server gives both to too
// many requests and to an account it has locked.
func isLimit(err error) bool {
	var answer *OAuth2Error
	return errors.As(err, &answer) && answer.Status == http.StatusTooManyRequests
}

// isRefusal reports whether err, the outcome of a login, is the server's no to the
// tenant or the account rather than an outage or a limit.
func isRefusal(err error) bool {
	var answer *OAuth2Error
	if errors.As(err, &answer) {
		return !answer.Transient()
	}
	return errors.Is(err, ErrInvalidTokenResponse)
}
