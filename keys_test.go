package authware

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/age"
	"github.com/ubyte-source/go-authware/v2/internal/flight"
)

// newTestKeySource fetches testJWKSURL through client, with the default cache TTL.
func newTestKeySource(client *http.Client) *keySource {
	cfg := &Config{HTTPClient: client, OAuth: OAuthConfig{
		JWKSURL: testJWKSURL, KeysCacheTTL: defaultKeysCacheTTL, FetchTimeout: time.Second,
	}}
	return newKeySource(&cfg.OAuth, newIssuer(cfg))
}

func TestNewKeySource(t *testing.T) {
	cfg := &Config{OAuth: OAuthConfig{JWKSURL: testJWKSURL, KeysCacheTTL: time.Hour, FetchTimeout: time.Second}}
	iss := &issuer{}
	s := newKeySource(&cfg.OAuth, iss)
	if s.idp != iss || s.jwksURL != testJWKSURL || s.sets.ttl != time.Hour || s.sets.timeout != time.Second ||
		s.sets.fetch == nil || s.waiting.status != http.StatusServiceUnavailable ||
		s.refetchWaiting.status != http.StatusServiceUnavailable {
		t.Fatalf("newKeySource = %+v, want the issuer, the JWKS URL, a 1h key cache fetching through s and refusals "+
			"with a 503", s)
	}
}

// TestKeySourceFetchLogsOnce fails the discovery of the issuer, finds no jwks_uri in
// its metadata and fails the download of a discovered and of a configured JWKS: each
// failure is logged once, by its fetch, which returns no set.
func TestKeySourceFetchLogsOnce(t *testing.T) {
	const base, notFound = "https://" + testIssuerHost, "answer refused: status 404"
	for _, tc := range []struct {
		name, msg, jwksURL string
		docs               map[string]func(string) string
		cause              string
		classes            []error
	}{
		{"failed discovery", "authware: metadata fetch failed", "", nil,
			"discovery failed: " + notFound + "\n" + notFound, nil},
		{"no jwks_uri", "authware: key fetch failed", "",
			openIDDoc(func(b string) string { return `{"issuer":"` + b + `"}` }),
			"discovery failed: invalid server metadata: no jwks_uri", []error{errDiscovery, errMetadata}},
		{"failed download", "authware: key fetch failed", "",
			openIDDoc(func(b string) string { return metadataDoc(b, b) }), notFound, nil},
		{"configured JWKS", "authware: key fetch failed", testJWKSURL, nil, notFound, nil},
	} {
		synctest.Test(t, func(t *testing.T) {
			var logs logCapture
			oc := OAuthConfig{Issuer: base, JWKSURL: tc.jwksURL}
			cfg := withDefaults(&Config{ErrorLog: slog.New(&logs), OAuth: oc})
			cfg.HTTPClient = &http.Client{Transport: hostTransport{testIssuerHost: http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					doc, ok := tc.docs[r.URL.EscapedPath()]
					if !ok {
						http.NotFound(w, r)
						return
					}
					writeBody(t, w, doc(base))
				})}}
			s, now := newKeySource(&cfg.OAuth, newIssuer(cfg)), time.Unix(testUnix, 1)
			_, err := s.get(marked(t), now)
			if !errors.Is(err, ErrKeysUnavailable) || err.Error() != ErrKeysUnavailable.Error()+": "+tc.cause ||
				slices.ContainsFunc(tc.classes, func(class error) bool { return !errors.Is(err, class) }) {
				t.Fatalf("%s: get = %v, want ErrKeysUnavailable: %s, wrapping %v", tc.name, err, tc.cause, tc.classes)
			}
			synctest.Wait()
			if got := logs.logged(); !logs.warned(tc.msg, errors.Unwrap(err)) || !got[0].inMarked {
				t.Fatalf("%s: logged %+v, want one %q record of the failure in the caller's context", tc.name, got,
					tc.msg)
			}
			if set, err := s.fetch(t.Context(), now); set != nil || err == nil {
				t.Fatalf("%s: fetch = %+v, %v, want no set with the failure", tc.name, set, err)
			}
		})
	}
}

// keyStep is one call of key at the offset from testUnix for kid, with the
// error and total server requests expected.
type keyStep struct {
	at     time.Duration
	kid    string
	want   error
	served int32
}

func runKeyStepsRS256(t *testing.T, s *keySource, srv *jwksServer, steps []keyStep) {
	t.Helper()
	for i, st := range steps {
		key, err := s.key(t.Context(), st.kid, mustAlgorithm(t, algRS256), time.Unix(testUnix, 1).Add(st.at))
		if !errors.Is(err, st.want) || (err == nil) == (key == nil) || srv.hits.Load() != st.served ||
			errors.Is(err, ErrKeysUnavailable) != errors.Is(st.want, errRetryBackoff) {
			t.Fatalf("step %d: key(%s at +%v) = %v, %v after %d requests; want %v after %d",
				i, st.kid, st.at, key, err, srv.hits.Load(), st.want, st.served)
		}
	}
}

// TestKeySourceKey asks for a kid the key set lacks, or whose key does not fit the alg:
// the set is refetched once per retry.After, until a rotation publishes the kid.
func TestKeySourceKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newJWKSServer(t, jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"})))
		s := newTestKeySource(srv.client())
		runKeyStepsRS256(t, s, srv, []keyStep{
			{at: 0, kid: "a", served: 1},
			{at: time.Second, kid: "b", want: errNoKey, served: 2},
			{at: 2 * time.Second, kid: "b", want: errNoKey, served: 2},
			{at: 31*time.Second - time.Nanosecond, kid: "b", want: errNoKey, served: 2},
		})
		srv.set(http.StatusOK, jwksDocument(t, publicJWK(t, testRSAKey2(), map[string]any{memberKid: "b"})))
		runKeyStepsRS256(t, s, srv, []keyStep{
			{at: 31 * time.Second, kid: "b", served: 3},
			{at: 32 * time.Second, kid: "b", served: 3},
			{at: 33 * time.Second, kid: "a", want: errNoKey, served: 3},
		})
		srv.set(http.StatusOK, jwksDocument(t, publicJWK(t, mustEdKey(t), map[string]any{memberKid: "c"})))
		runKeyStepsRS256(t, s, srv, []keyStep{
			{at: 2 * time.Minute, kid: "c", want: errNoKey, served: 4},
			{at: 3 * time.Minute, kid: "c", want: errNoKey, served: 5},
			{at: 4 * time.Minute, want: errNoKey, served: 6},
		})
	})
}

// TestKeySourceKeySlowFetch refetches a set that lacks the kid as soon as it arrives,
// and again 30s after that refetch started, however long the first fetch took.
func TestKeySourceKeySlowFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const slow = time.Second - time.Nanosecond
		srv := newJWKSServer(t, jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"})))
		client := srv.client()
		served := client.Transport
		client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if srv.hits.Load() == 0 {
				time.Sleep(slow)
			}
			return served.RoundTrip(r)
		})
		runKeyStepsRS256(t, newTestKeySource(client), srv, []keyStep{
			{at: 0, kid: "b", want: errNoKey, served: 2},
			{at: slow + fetchPause - time.Nanosecond, kid: "b", want: errNoKey, served: 2},
			{at: slow + fetchPause, kid: "b", want: errNoKey, served: 3},
		})
	})
}

// TestKeySourceKeyRefetchFails fails the forced refetch: the keys are
// unavailable, and the answer carries the unknown kid and the failure; while
// the failure backs off, an unknown kid finds the same refusal, built once.
func TestKeySourceKeyRefetchFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv := newJWKSServer(t, jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"})))
		s := newTestKeySource(srv.client())
		runKeyStepsRS256(t, s, srv, []keyStep{{at: 0, kid: "a", served: 1}})
		srv.set(http.StatusServiceUnavailable, nil)
		now, alg := time.Unix(testUnix, 1), mustAlgorithm(t, algRS256)
		key, err := s.key(t.Context(), "b", alg, now)
		const refetching = "authware: verification keys unavailable: no JWT verification key found; " +
			"refetching the keys: "
		if !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, errNoKey) ||
			err.Error() != refetching+"answer refused: status 503" || key != nil || srv.hits.Load() != 2 {
			t.Fatalf("key(b) = %v, %v after %d requests, want %sthe 503 after 2", key, err, srv.hits.Load(), refetching)
		}
		runKeyStepsRS256(t, s, srv, []keyStep{
			{at: time.Second, kid: "a", served: 2},
			{at: fetchPause - time.Nanosecond, kid: "b", want: errRetryBackoff, served: 2},
		})
		assertAllocs(t, 0, func() { _, err = s.key(t.Context(), "b", alg, now.Add(time.Second)) })
		if !errors.Is(err, ErrKeysUnavailable) || err.Error() != refetching+"waiting after a failed fetch" {
			t.Fatalf("key(b) while the refetch backs off = %v, want %sthe wait", err, refetching)
		}
		srv.set(http.StatusOK, jwksDocument(t, publicJWK(t, testRSAKey2(), map[string]any{memberKid: "b"})))
		runKeyStepsRS256(t, s, srv, []keyStep{{at: fetchPause, kid: "b", served: 3}})
	})
}

// TestKeySourceKeyJoinsRefetch rotates the keys while tokens of the new kid
// arrive together: the one refetch they force serves them all, and nothing is logged.
func TestKeySourceKeyJoinsRefetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"}))
		rotated := jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"}),
			publicJWK(t, testRSAKey2(), map[string]any{memberKid: "b"}))
		release := make(chan struct{})
		var fetches atomic.Int32
		var logs logCapture
		cfg := &Config{
			ErrorLog: slog.New(&logs),
			HTTPClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				body := old
				if fetches.Add(1) > 1 {
					<-release
					body = rotated
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Request: r},
					nil
			})},
			OAuth: OAuthConfig{JWKSURL: testJWKSURL, KeysCacheTTL: defaultKeysCacheTTL, FetchTimeout: time.Second},
		}
		s := newKeySource(&cfg.OAuth, newIssuer(cfg))
		now, alg := time.Unix(testUnix, 1), mustAlgorithm(t, algRS256)
		if _, err := s.key(t.Context(), "a", alg, now); err != nil {
			t.Fatalf("key(a) = %v, want the key", err)
		}
		errs := make(chan error, 8)
		for range 8 {
			go func() {
				_, err := s.key(t.Context(), "b", alg, now.Add(time.Second))
				errs <- err
			}()
		}
		synctest.Wait()
		close(release)
		for range 8 {
			if err := <-errs; err != nil {
				t.Errorf("key(b) during the rotation = %v, want the key of the refetch", err)
			}
		}
		synctest.Wait()
		if n, got := fetches.Load(), logs.logged(); n != 2 || len(got) != 0 {
			t.Fatalf("JWKS fetches = %d with %+v logged, want 2 and nothing logged: the first and the one forced "+
				"refetch", n, got)
		}
	})
}

// TestKeySourceKeyUnavailable refuses a lookup without keys with the failure of their
// fetch and, while that backs off, with a refusal built once.
func TestKeySourceKeyUnavailable(t *testing.T) {
	srv := newJWKSServer(t, nil)
	srv.set(http.StatusServiceUnavailable, nil)
	s := newTestKeySource(srv.client())
	now, alg := time.Unix(testUnix, 1), mustAlgorithm(t, algRS256)
	key, err := s.key(t.Context(), "", alg, now)
	if !errors.Is(err, ErrKeysUnavailable) || !errorMatches(err, statusError(http.StatusServiceUnavailable)) ||
		key != nil {
		t.Fatalf("key = %v, %v, want ErrKeysUnavailable caused by the 503", key, err)
	}
	assertAllocs(t, 0, func() {
		_, err := s.key(t.Context(), "", alg, now.Add(time.Second))
		if !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, errRetryBackoff) || errors.Is(err, errNoKey) {
			t.Fatalf("key while the fetch backs off = %v, want ErrKeysUnavailable of errRetryBackoff alone", err)
		}
	})
}

// TestKeySourceKeyPausedClient fails a fetch, and a forced refetch, whose client meets
// the pause of another gate: the refusal carries that failure, not a pause of its own.
func TestKeySourceKeyPausedClient(t *testing.T) {
	paused := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errRetryBackoff
	})}
	now, alg := time.Unix(testUnix, 1), mustAlgorithm(t, algRS256)
	first, forced := newTestKeySource(paused), newTestKeySource(paused)
	forced.sets.snap.Store(&snapshot[*jwkSet]{fetched: age.NewStamp(now), value: &jwkSet{}})
	const sent = `send request: Get "` + testJWKSURL + `": waiting after a failed fetch`
	for want, s := range map[string]*keySource{
		"authware: verification keys unavailable: " + sent:                                                     first,
		"authware: verification keys unavailable: no JWT verification key found; refetching the keys: " + sent: forced,
	} {
		if _, err := s.key(t.Context(), "b", alg, now); err == nil || err.Error() != want {
			t.Errorf("key = %v, want %s", err, want)
		}
	}
}

// TestKeySourceKeyRefreshIsOneFetch leaves a refresh alone while it discovers the
// issuer: it goes on to the keys, which stall, and ends one FetchTimeout after it
// started, also for a caller that joins it, and warns once under the values it got.
func TestKeySourceKeyRefreshIsOneFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs logCapture
		discovered := answerWith(http.StatusOK, metadataDoc(testIssuerURL, testIssuerURL))
		cfg := withDefaults(&Config{ErrorLog: slog.New(&logs), OAuth: OAuthConfig{Issuer: testIssuerURL}})
		cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() == testIssuerURL+testJWKSPath {
				return stall(r)
			}
			time.Sleep(3 * time.Second)
			return discovered(r)
		})}
		s, alg, start := newKeySource(&cfg.OAuth, newIssuer(cfg)), mustAlgorithm(t, algRS256), time.Now()
		first, cancel := context.WithTimeout(marked(t), time.Second)
		defer cancel()
		_, left := s.key(first, "", alg, time.Now())
		time.Sleep(4 * time.Second)
		_, err := s.key(t.Context(), "", alg, time.Now())
		if elapsed := time.Since(start); !errors.Is(left, flight.ErrAbandoned) || errors.Is(err, flight.ErrAbandoned) ||
			!errors.Is(err, ErrKeysUnavailable) || elapsed != wantFetchTimeout {
			t.Fatalf("key = %v, then %v %v after the refresh started, want it left alone, then its failure after %v",
				left, err, elapsed, wantFetchTimeout)
		}
		synctest.Wait()
		if got := logs.logged(); !logs.warned("authware: key fetch failed", context.DeadlineExceeded) ||
			!got[0].inMarked {
			t.Fatalf("logged %+v, want one warning in a marked context that has not ended", got)
		}
	})
}

// TestKeySourceKeyFromErrorLog has the log of a program ask for a key for each record,
// one at a time, while the provider is down: a line of the program has the last key at
// once, and so have the records of the metadata and key fetches that it makes fail.
func TestKeySourceKeyFromErrorLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		set, err := parseJWKS(string(jwksDocument(t, publicJWK(t, testRSAKey(), map[string]any{memberKid: "a"}))))
		if err != nil {
			t.Fatalf("parseJWKS = %v, want the key a", err)
		}
		logs, turn, asked := &logCapture{}, make(chan struct{}, 1), []error(nil)
		cfg := withDefaults(&Config{ErrorLog: slog.New(logs), OAuth: OAuthConfig{Issuer: testIssuerURL}})
		cfg.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return nil, errUpstream
		})}
		s, alg := newKeySource(&cfg.OAuth, newIssuer(cfg)), mustAlgorithm(t, algRS256)
		s.sets.snap.Store(&snapshot[*jwkSet]{fetched: age.NewStamp(time.Now()), value: set})
		s.idp.metadata.snap.Store(&snapshot[*serverMetadata]{
			fetched: age.NewStamp(time.Now()), value: &serverMetadata{jwksURI: testJWKSURL},
		})
		logs.then = func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			if len(asked) < 4 {
				_, err := s.key(t.Context(), "a", alg, time.Now())
				asked = append(asked, err)
			}
		}
		time.Sleep(wantKeysTTL)
		start := time.Now()
		cfg.ErrorLog.Info("a line of the program")
		synctest.Wait()
		records := logs.logged()
		got := make([]string, len(records))
		for i, rec := range records {
			got[i] = rec.msg
		}
		slices.Sort(got)
		want := []string{"a line of the program", "authware: key fetch failed", "authware: metadata fetch failed"}
		if !slices.Equal(asked, []error{nil, nil, nil}) || !slices.Equal(got, want) || time.Since(start) != 0 {
			t.Fatalf("key = %v to the log of %q after %v, want the last key at once for each of %q", asked, got,
				time.Since(start), want)
		}
	})
}

func TestKeySourceGet(t *testing.T) {
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"document", []byte(`{"keys":[{"kty":"oct"}]}`), errInvalidJWKS},
		{"size", make([]byte, 1<<20+1), errBodyTooLarge},
	} {
		srv := newJWKSServer(t, tc.body)
		set, err := newTestKeySource(srv.client()).get(t.Context(), time.Unix(testUnix, 1))
		var ae *authError
		if !errors.Is(err, tc.want) || !errors.As(err, &ae) || ae.status != http.StatusServiceUnavailable ||
			set != nil {
			t.Errorf("%s: get = %v, %v, want a 503 ErrKeysUnavailable caused by %v", tc.name, set, err, tc.want)
		}
	}
}

// TestKeySourceFetchCachesMetadata refetches the keys after the TTL: the metadata is
// discovered again only once its own TTL passes.
func TestKeySourceFetchCachesMetadata(t *testing.T) {
	jwks := jwksDocument(t, publicJWK(t, testRSAKey(), nil))
	srv := newMetadataServer(t, map[string]func(string) string{
		testOpenIDConfiguration: func(b string) string { return metadataDoc(b, b) },
		testJWKSPath:            func(string) string { return string(jwks) },
	})
	cfg := withDefaults(&Config{OAuth: OAuthConfig{Issuer: srv.URL}})
	s := newKeySource(&cfg.OAuth, newIssuer(cfg))
	now := time.Unix(testUnix, 1)
	for _, at := range []time.Duration{0, time.Second, defaultKeysCacheTTL} {
		if set, err := s.fetch(t.Context(), now.Add(at)); err != nil || len(set.keys) != 1 {
			t.Fatalf("fetch(+%v) = %+v, %v, want the one key", at, set, err)
		}
	}
	want := []string{testOpenIDConfiguration, testJWKSPath, testJWKSPath, testOpenIDConfiguration, testJWKSPath}
	if !slices.Equal(srv.paths, want) {
		t.Fatalf("requests = %v, want %v", srv.paths, want)
	}
}

func TestKeySourceFetchSizeLimit(t *testing.T) {
	jwks := jwksDocument(t, publicJWK(t, testRSAKey(), nil))
	exact := newJWKSServer(t, slices.Concat(bytes.Repeat([]byte(" "), 1<<20-len(jwks)), jwks))
	set, err := newTestKeySource(exact.client()).fetch(t.Context(), time.Unix(testUnix, 1))
	if err != nil || len(set.keys) != 1 {
		t.Fatalf("fetch(1 MiB JWKS) = %+v, %v, want the one key", set, err)
	}
}

// refetchedKeySource returns a source of the RS256 key "a" whose refetch,
// forced by the unknown kid "b" at now, has run, and its JWKS server.
func refetchedKeySource(b *testing.B, alg algorithm, now time.Time) (*keySource, *jwksServer) {
	b.Helper()
	srv := newJWKSServer(b, jwksDocument(b, publicJWK(b, testRSAKey(), map[string]any{memberKid: "a"})))
	s := newTestKeySource(srv.client())
	if _, err := s.key(b.Context(), "b", alg, now); !errors.Is(err, errNoKey) {
		b.Fatalf("key(b) = %v, want errNoKey", err)
	}
	return s, srv
}

// BenchmarkKeySourceKey resolves a known kid and, within retry.After of the
// forced refetch, an unknown one.
func BenchmarkKeySourceKey(b *testing.B) {
	now, alg := time.Unix(testUnix, 1), mustAlgorithm(b, algRS256)
	s, srv := refetchedKeySource(b, alg, now)
	for _, tc := range []struct {
		kid  string
		want error
	}{
		{"a", nil},
		{"b", errNoKey},
	} {
		b.Run(tc.kid, func(b *testing.B) {
			if _, err := s.key(b.Context(), tc.kid, alg, now); !errors.Is(err, tc.want) {
				b.Fatalf("key(%s) = %v, want %v", tc.kid, err, tc.want)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.key(b.Context(), tc.kid, alg, now); !errors.Is(err, tc.want) {
					b.Fatalf("key(%s) = %v, want %v", tc.kid, err, tc.want)
				}
			}
		})
	}
	if hits := srv.hits.Load(); hits != 2 {
		b.Fatalf("JWKS requests = %d, want 2", hits)
	}
}

// BenchmarkKeySourceKeyParallel resolves the unknown kid from every
// goroutine within retry.After of the forced refetch.
func BenchmarkKeySourceKeyParallel(b *testing.B) {
	now, alg := time.Unix(testUnix, 1), mustAlgorithm(b, algRS256)
	s, srv := refetchedKeySource(b, alg, now)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := s.key(context.Background(), "b", alg, now); !errors.Is(err, errNoKey) {
				b.Errorf("key(b) = %v, want errNoKey", err)
				return
			}
		}
	})
	if hits := srv.hits.Load(); hits != 2 {
		b.Fatalf("JWKS requests = %d, want 2", hits)
	}
}

func BenchmarkKeySourceGet(b *testing.B) {
	srv := newJWKSServer(b, jwksDocument(b, publicJWK(b, testRSAKey(), map[string]any{memberKid: "a"})))
	s := newTestKeySource(srv.client())
	now := time.Unix(testUnix, 1)
	if _, err := s.get(b.Context(), now); err != nil {
		b.Fatalf("get = %v, want the key set", err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := s.get(context.Background(), now); err != nil {
				b.Errorf("get = %v, want the key set", err)
				return
			}
		}
	})
	if hits := srv.hits.Load(); hits != 1 {
		b.Fatalf("JWKS requests = %d, want 1", hits)
	}
}
