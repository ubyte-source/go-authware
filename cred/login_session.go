package cred

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"time"
)

// maxSessions bounds the tenants whose session is kept.
const maxSessions = 1024

// seat is the place of one tenant among those whose session is kept.
type seat struct {
	cached *CachedSource
	// used counts the requests up to the last one that named the tenant.
	used uint64
}

// rank orders the seats by which goes first at now: those without a session whose wait
// after a failed login is over, and then by the last request that named their tenant.
func (s *seat) rank(now time.Time) uint64 {
	if e := s.cached.cur.Load(); (e == nil || e.tok == nil) && s.cached.backoff.Ended(now) {
		return 0
	}
	return s.used
}

// sessions is the source of a NewLogin signer: it keeps the session of each tenant,
// opened for that tenant and never moved to another.
type sessions struct {
	account *account

	// mu guards seats and uses, the count of the requests.
	mu    sync.Mutex
	seats map[string]*seat
	uses  uint64
}

// errNoTenants refuses a tenant named to a login that has no member for it.
var errNoTenants = fmt.Errorf("%w: the login has no tenants", ErrInvalidTenant)

// Token returns the session of the tenant ctx names, or the one opened without any.
func (s *sessions) Token(ctx context.Context) (*Token, error) {
	tenant, named := ctx.Value(tenantKey{}).(string)
	if named && !s.account.logins.body.takesTenant() {
		return nil, errNoTenants
	}
	return s.source(tenant).Token(ctx)
}

// Invalidate drops the session stale carries, or keeps it while every login waits after
// a failure: until another can replace it, it may still serve.
func (s *sessions) Invalidate(stale *Token) {
	if s.account.backoff.Waiting(time.Now()) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, st := range s.seats {
		st.cached.Invalidate(stale)
	}
}

// source returns the source of the sessions of tenant. One without a seat takes the
// place of the first when no other is free.
func (s *sessions) source(tenant string) *CachedSource {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.seats[tenant]
	if !ok {
		if len(s.seats) >= maxSessions {
			delete(s.seats, s.first())
		}
		// The clone frees the text of the request that tenant may be a view of.
		tenant = strings.Clone(tenant)
		st = &seat{cached: s.newSource(tenant)}
		s.seats[tenant] = st
	}
	s.uses++
	st.used = s.uses
	return st.cached
}

// first returns a tenant whose seat goes before any other.
func (s *sessions) first() string {
	now := time.Now()
	return slices.MinFunc(slices.Collect(maps.Keys(s.seats)), func(a, b string) int {
		return cmp.Compare(s.seats[a].rank(now), s.seats[b].rank(now))
	})
}

// loginSteps is the number of timed steps of a login: the wait for its turn, the login
// and the one that tells a refused tenant from refused credentials.
const loginSteps = 3

// newSource returns the source of the sessions of tenant, which logs its own failures.
func (s *sessions) newSource(tenant string) *CachedSource {
	return &CachedSource{
		src: &tenantLogin{account: s.account, tenant: tenant, opened: tenant == ""},
		settings: &cacheConfig{
			log:     slog.New(slog.DiscardHandler),
			resume:  heldUntil,
			skew:    defaultCacheSkew,
			timeout: loginSteps * min(s.account.timeout, math.MaxInt64/loginSteps),
		},
	}
}
