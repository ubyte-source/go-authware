package cred

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/ubyte-source/go-authware/v2/internal/retry"
)

// tenantLogin opens the sessions of one tenant; its calls never overlap.
type tenantLogin struct {
	account *account
	tenant  string
	// refusals counts the logins refused in a row.
	refusals int
	// denied tells that the server refused or limited a login since the last one that
	// opened, and opened that one has; that without a tenant counts so from the start.
	denied, opened bool
}

// Token opens a session of the tenant.
func (l *tenantLogin) Token(ctx context.Context) (*Token, error) {
	tok, err := l.open(ctx)
	if err != nil {
		return nil, fmt.Errorf(errPrefix+"login: %w", err)
	}
	return tok, nil
}

// heldError is the failure of a login whose tenant is not tried again before until, a
// zero until allowing it at once.
type heldError struct {
	until time.Time
	err   error
	// failed holds the logins that did not open, that of the tenant first.
	failed []failedLogin
}

// Error is the text of the failure.
func (e *heldError) Error() string { return e.err.Error() }

// Unwrap returns the failure.
func (e *heldError) Unwrap() error { return e.err }

// open logs in to the tenant in a turn of the account; its error is a *heldError.
func (l *tenantLogin) open(ctx context.Context) (*Token, error) {
	if !l.account.take(ctx) {
		return nil, &heldError{err: ErrTooManyLogins}
	}
	defer l.account.leave()
	if err := l.held(time.Now()); err != nil {
		return nil, &heldError{err: err}
	}
	tok, end, err := l.account.try(ctx, l.tenant)
	switch end {
	case loginOpened:
		l.refusals, l.denied, l.opened = 0, false, true
		return tok, nil
	case loginRefused, loginThrottled:
		return nil, l.judge(ctx, end, err)
	case loginOutage:
	}
	return nil, &heldError{
		until:  time.Now().Add(retry.After),
		err:    err,
		failed: []failedLogin{{tenant: l.tenant, err: err}},
	}
}

// errStrays refuses a login to a tenant that never opened after maxStrays others.
var errStrays = fmt.Errorf("%w: a tenant that never opened waits after some that the server denied", ErrTooManyLogins)

// held returns why a login of the tenant waits at now, or nil when it does not.
func (l *tenantLogin) held(now time.Time) error {
	a, end := l.account, now
	if l.denied {
		end = now.Add(-a.lag)
	}
	switch {
	case a.backoff.Waiting(end):
		return fmt.Errorf("every login waits after a failed one: %w", a.cause)
	case !l.opened && a.crowded(now):
		return errStrays
	}
	return nil
}

// tenantLimitWait is the wait of a tenant after each 429 to it alone.
const tenantLimitWait = 2 * time.Minute

// judge returns the error of a login that ended refused or limited with cause: it names
// the tenant's own wait but when a limit may be one of the account, whose pause is
// enough, and holds that login and the one that did not vouch for the account.
func (l *tenantLogin) judge(ctx context.Context, end ending, cause error) error {
	l.denied = true
	good, failed := l.account.vouch(ctx)
	now := time.Now()
	held := &heldError{err: cause}
	switch {
	case end == loginRefused:
		l.refusals++
		held.until = now.Add(refusalWait(l.refusals))
		if good {
			held.err = fmt.Errorf("%w: the server refuses it alone: %w", ErrInvalidTenant, cause)
		}
	case good:
		held.until = now.Add(tenantLimitWait)
	}
	if good && !l.opened {
		l.account.stray(now)
	}
	held.failed = slices.Insert(failed, 0, failedLogin{tenant: l.tenant, err: held.err})
	return held
}

// heldUntil returns the instant from which a tenant whose refresh failed with err at
// now is tried again: the one err names, or the end of the pause of any failure.
func heldUntil(err error, now time.Time, _ time.Duration) time.Time {
	var held *heldError
	if errors.As(err, &held) {
		return held.until
	}
	return resumeAfter(err, now, 0)
}

// maxTenant bounds a tenant in bytes.
const maxTenant = 256

// tenantKey is the context key of WithTenant.
type tenantKey struct{}

// WithTenant returns a copy of ctx, not nil, in which a NewLogin signer signs with the
// session of tenant and with no other, or the error of CheckTenant.
func WithTenant(ctx context.Context, tenant string) (context.Context, error) {
	if err := CheckTenant(tenant); err != nil {
		return nil, err
	}
	return context.WithValue(ctx, tenantKey{}, tenant), nil
}

// CheckTenant returns an error wrapping ErrInvalidTenant unless tenant is UTF-8 text of
// 1 to 256 bytes.
func CheckTenant(tenant string) error {
	if tenant == "" || len(tenant) > maxTenant || !utf8.ValidString(tenant) {
		return fmt.Errorf("%w: it is not UTF-8 text of 1 to %d bytes", ErrInvalidTenant, maxTenant)
	}
	return nil
}
