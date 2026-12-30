package authware

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ubyte-source/go-authware/v2/internal/oauthwire"
	"github.com/ubyte-source/go-authware/v2/secret"
)

// Literals of the gate tests: the check headers, the endpoint mounted, the resource
// member, a byte that spoils a credential, the allocations of refusals and of a decoded
// token's text, and a token whose header is no base64url.
const (
	headerSubject     = "X-Auth-Subject"
	headerScopes      = "X-Auth-Scopes"
	headerMethod      = "X-Auth-Method"
	testAPIOrigin     = "http://api.example"
	testEndpoint      = "/mcp"
	memberResource    = "resource"
	wrongByte         = "x"
	denyAllocs        = 2
	oauthDenyAllocs   = 3
	decodedTextAllocs = 1
	malformedJWT      = "a.b.c"
)

// testBearerMethod is the documented bearer token transport.
const testBearerMethod = "header"

// describedAt is where the segment after the metadata prefix lies among those a
// rooted path splits into.
const describedAt = 3

// oauthToken signs a token of testUser accepted by validOAuth, granting scope.
func oauthToken(tb testing.TB, scope string) string {
	tb.Helper()
	claims := claimsWith(map[string]any{claimExp: time.Now().Add(time.Hour).Unix(), claimScope: scope})
	return signToken(tb, algHS256, []byte(testLongSecret), "", claims)
}

// benchToken signs benchClaims of scope for the gate of benchOAuth.
func benchToken(b *testing.B, scope string) string {
	b.Helper()
	return signToken(b, algHS256, []byte(testLongSecret), "", benchClaims(scope))
}

// realmConfig returns the valid Config of mode with realm.
func realmConfig(t *testing.T, mode Mode, realm string) *Config {
	t.Helper()
	cfg := staticConfigs()[mode]
	if cfg == nil {
		t.Fatalf("staticConfigs()[%s] = nil, want a Config", mode)
		return nil
	}
	cfg.Realm = realm
	return cfg
}

func TestNew(t *testing.T) {
	for mode, cfg := range staticConfigs() {
		if g := mustGate(t, cfg); g.Mode() != mode {
			t.Errorf("Mode() = %q, want %q", g.Mode(), mode)
		}
	}
	for name, cfg := range map[string]*Config{
		"nil": nil, "no mode, a token set": {Bearer: BearerConfig{Token: secret.New(testLongSecret)}},
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("New(%s) = %v, want ErrInvalidConfig", name, err)
		}
	}
}

func TestNewDoesNotAliasConfig(t *testing.T) {
	cfg := validOAuth()
	cfg.OAuth.RequiredScopes = []string{testRead}
	g := mustGate(t, cfg)
	cfg.OAuth.RequiredScopes[0] = testAdmin
	if oauth, ok := g.auth.(*oauthAuthenticator); !ok || !slices.Equal(oauth.required, []string{testRead}) {
		t.Fatalf("required scopes = %+v, want [%s] after the caller edits its slice", g.auth, testRead)
	}
}

// testToolPath is a path below testEndpoint, past the 64 bytes that a cut might keep.
const testToolPath = testEndpoint + "/Tools%22-of-a-name-past-the-64-bytes-that-a-cut-might-keep="

// TestGateMiddlewareChallenges answers the challenge of each mode, which names the path
// of the request, whatever its method, its X-Original-URI and its context are.
func TestGateMiddlewareChallenges(t *testing.T) {
	const path = "/.well-known" + testToolPath + "/"
	meta := `resource_metadata="` + testAPIOrigin + `/.well-known/oauth-protected-resource` + path + `"`
	tests := []struct {
		mode        Mode
		status      int
		credentials string
		want        string
	}{
		{ModeBearer, http.StatusUnauthorized, "", `Bearer realm="%s"`},
		{ModeBearer, http.StatusUnauthorized, "Bearer x",
			`Bearer realm="%s", error="invalid_token", error_description="invalid bearer token"`},
		{ModeAPIKey, http.StatusUnauthorized, "", `ApiKey realm="%s"`},
		{ModeAPIKey, http.StatusUnauthorized, "ApiKey x", `ApiKey realm="%s"`},
		{ModeOAuth, http.StatusUnauthorized, "", `Bearer realm="%s", ` + meta},
		{ModeMTLS, http.StatusForbidden, "", ""},
	}
	for _, tc := range tests {
		for method, realm := range map[string]string{http.MethodOptions: testRealm, http.MethodHead: ""} {
			g := mustGate(t, realmConfig(t, tc.mode, realm))
			h := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("next reached without credentials, want the challenge")
			}))
			r := newReq(t, method, testAPIOrigin+path+"?q=1", http.NoBody)
			r.Header.Set(headerOriginalURI, testEndpoint)
			if tc.credentials != "" {
				r.Header.Set(headerAuthorization, tc.credentials)
			}
			w := serve(h, r.WithContext(WithIdentity(r.Context(), &Identity{})))
			got, body := w.Header().Values(headerChallenge), strings.ToLower(http.StatusText(tc.status))+"\n"
			want := strings.ReplaceAll(tc.want, "%s", cmp.Or(realm, "restricted"))
			if w.Code != tc.status || strings.Join(got, "|") != want || (want == "") != (got == nil) ||
				w.Body.String() != body {
				t.Errorf("%s: Middleware of %s with %q = %d %q %q, want %d %q %q", tc.mode, method, tc.credentials,
					w.Code, got, w.Body, tc.status, want, body)
			}
		}
	}
}

// TestGateMiddlewareStripped challenges with the bare metadata URL a request whose path
// http.StripPrefix left without its first slash.
func TestGateMiddlewareStripped(t *testing.T) {
	h := http.StripPrefix("/files/", mustGate(t, validOAuth()).Middleware(http.NotFoundHandler()))
	const want = `Bearer realm="restricted", resource_metadata="` + testAPIOrigin +
		`/.well-known/oauth-protected-resource"`
	for _, path := range []string{"/files/tool/1", "/files/%2Ftool"} {
		w := serve(h, newReq(t, http.MethodGet, testAPIOrigin+path, http.NoBody))
		if got := w.Header().Get(headerChallenge); got != want {
			t.Errorf("Middleware of %s behind StripPrefix = %q, want %q", path, got, want)
		}
	}
}

// TestGateMiddlewareKeepsTheContext serves next under a child of the context of the
// request, which ends with it.
func TestGateMiddlewareKeepsTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(marked(t))
	defer cancel()
	kept := false
	h := mustGate(t, &Config{Mode: ModeNone}).Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, stored := IdentityFromContext(r.Context())
		cancel()
		kept = stored && isMarked(r.Context()) && r.Context().Err() != nil
	}))
	h.ServeHTTP(httptest.NewRecorder(), newReq(t, http.MethodGet, pathRoot, http.NoBody).WithContext(ctx))
	if !kept {
		t.Fatal("Middleware served next outside the caller's context, want its values, its end and the identity")
	}
}

// TestOriginalPathAllocs reads a request without X-Original-URI without
// allocating.
func TestOriginalPathAllocs(t *testing.T) {
	r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
	assertAllocs(t, 0, func() {
		if got := originalPath(r); got != "" {
			t.Fatalf("originalPath = %q, want empty", got)
		}
	})
}

// TestGateMiddlewareStoresIdentity passes the identity of a token to next, and keeps
// from it a token whose signature fails, which it challenges.
func TestGateMiddlewareStoresIdentity(t *testing.T) {
	g := mustGate(t, validOAuth())
	var got *Identity
	served := 0
	h := g.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ = IdentityFromContext(r.Context())
		served++
	}))
	r := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+oauthToken(t, testRead))
	w := serve(h, r)
	if _, held := IdentityFromContext(r.Context()); w.Code != http.StatusOK || got.Subject() != testUser ||
		!got.HasScope(testRead) || held {
		t.Fatalf("Middleware = %d with identity %+v, in the caller's request too %t; want 200 with %s granted %s in "+
			"the request of next alone", w.Code, got, held, testUser, testRead)
	}
	r.Header.Set(headerAuthorization, "Bearer "+oauthToken(t, testRead)+wrongByte)
	w = serve(h, r)
	const want = `Bearer realm="restricted", error="invalid_token", error_description="invalid JWT signature", ` +
		`resource_metadata="http://example.com/.well-known/oauth-protected-resource"`
	if w.Code != http.StatusUnauthorized || w.Header().Get(headerChallenge) != want || served != 1 {
		t.Fatalf("Middleware = %d %q after %d requests served; want 401 %q after 1", w.Code,
			w.Header().Get(headerChallenge), served, want)
	}
}

// checkAnswer is the answer of the check endpoint as a connection carries it:
// the status, its caching, the subject and the scopes, and whether each is sent.
type checkAnswer struct {
	subject, scopeLine, cached string
	status                     int
	subjectSent, scopesSent    bool
}

// wireAnswer serves the check of token through h and returns its answer as
// net/http writes the header to a connection and net/textproto reads it.
func wireAnswer(t *testing.T, h http.Handler, token string) checkAnswer {
	t.Helper()
	w := serve(h, bearerRequest(t, token))
	var wire strings.Builder
	if err := w.Header().Write(&wire); err != nil {
		t.Fatalf("Write = %v, want the header lines", err)
	}
	hd, err := textproto.NewReader(bufio.NewReader(strings.NewReader(wire.String() + "\r\n"))).ReadMIMEHeader()
	if err != nil {
		t.Fatalf("ReadMIMEHeader(%q) = %v, want the header", wire.String(), err)
	}
	return checkAnswer{
		subject: hd.Get(headerSubject), scopeLine: hd.Get(headerScopes), status: w.Code,
		subjectSent: hd[headerSubject] != nil, scopesSent: hd[headerScopes] != nil, cached: hd.Get(headerCacheControl),
	}
}

// FuzzGateCheckHandler answers the check of a token of any subject and scope at
// testUnix: the identity of one within tokenLimit that referenceClaims accepts
// arrives unchanged, and any other token is challenged and names nobody.
func FuzzGateCheckHandler(f *testing.F) {
	for _, seed := range [][2]string{
		{testUser, testReadW}, {" user", testRead}, {"a\tb", "a\tb"}, {testUser, "x\r\nadmin"},
		{"user@example.com", testRead},
		{"caf\u00e9 \u00a0", ""}, {"", testRead}, {"user ", `a"b`}, {"a\nb", " "}, {"a\tb", testRead},
		{`q"uo\te`, "read:all !#[]~ urn:x:y https://api.example/a.b-c_d"},
		{strings.Repeat("<", 2025), ""},
	} {
		f.Add(seed[0], seed[1])
	}
	h := mustGate(f, validOAuth()).CheckHandler()
	f.Fuzz(func(t *testing.T, subject, scope string) {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(time.Unix(testUnix, 0)))
			payload := mustJSON(t, claimsWith(map[string]any{claimSub: subject, claimScope: scope}))
			token := signRaw(t, algHS256, []byte(testLongSecret), `{"alg":"HS256"}`, payload)
			got := wireAnswer(t, h, token)
			want := checkAnswer{status: http.StatusUnauthorized, cached: "no-store"}
			if c, err := referenceClaims(payload); err == nil && len(token) <= tokenLimit {
				want = checkAnswer{
					subject: c.subject, scopeLine: strings.Join(c.scopes, " "), status: http.StatusOK,
					subjectSent: true, scopesSent: len(c.scopes) > 0, cached: "no-store",
				}
			}
			if got != want {
				t.Fatalf("check answer to %s = %+v, want %+v", payload, got, want)
			}
		})
	})
}

// TestGateKeysUnavailable answers, from Middleware and CheckHandler, 503 with
// Retry-After and without a challenge to a token whose key is missing when the first
// fetch or the refetch it forces fails, and while that failure backs off.
func TestGateKeysUnavailable(t *testing.T) {
	key := testRSAKey()
	claims := map[string]any{
		claimIss: testIssuerURL, claimAud: "a", claimSub: testUser, claimExp: time.Now().Add(time.Hour).Unix(),
	}
	for _, fetched := range []bool{true, false} {
		srv := newJWKSServer(t, jwksDocument(t, publicJWK(t, key, map[string]any{memberKid: "a"})))
		g := mustGate(t, &Config{Mode: ModeOAuth, HTTPClient: srv.client(), OAuth: OAuthConfig{Issuer: testIssuerURL,
			Audience: "a", JWKSURL: testJWKSURL}})
		if fetched {
			w := serve(g.Middleware(http.NotFoundHandler()),
				bearerRequest(t, signToken(t, algRS256, key, "a", claims)))
			if w.Code != http.StatusNotFound {
				t.Fatalf("Middleware(kid a) = %d, want the 404 of next", w.Code)
			}
		}
		srv.set(http.StatusServiceUnavailable, nil)
		r := bearerRequest(t, signToken(t, algRS256, key, "b", claims))
		for name, h := range map[string]http.Handler{
			"Middleware": g.Middleware(http.NotFoundHandler()), "CheckHandler": g.CheckHandler(),
		} {
			for range 2 {
				w := serve(h, r)
				if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "30" ||
					w.Header().Get(headerChallenge) != "" || w.Body.String() != "service unavailable\n" {
					t.Fatalf("%s with keys fetched %t = %d %v %q, want 503 with Retry-After 30 and no challenge", name,
						fetched, w.Code, w.Header(), w.Body.String())
				}
			}
		}
	}
}

// TestGateMiddlewareNamesTheOrigin names the metadata on the public URL, and without
// one on the host as the client wrote it and the scheme it used, forwarded only by a
// proxy that is trusted.
func TestGateMiddlewareNamesTheOrigin(t *testing.T) {
	overTLS := newReq(t, http.MethodGet, "https://API.example/mcp", http.NoBody)
	overTLS.TLS = &tls.ConnectionState{}
	forwarding := newReq(t, http.MethodGet, "http://api.example/mcp", http.NoBody)
	forwarding.Header.Set("X-Forwarded-Proto", "https")
	for _, tc := range []struct {
		r              *http.Request
		public, origin string
		trust          bool
	}{
		{newReq(t, http.MethodGet, "http://internal:8080/mcp", http.NoBody), testPublicURL, testPublicURL, false},
		{overTLS, "", "https://API.example", false},
		{forwarding, "", "http://api.example", false},
		{forwarding, "", "https://api.example", true},
	} {
		cfg := validOAuth()
		cfg.OAuth.PublicURL, cfg.OAuth.TrustForwardedProto = tc.public, tc.trust
		w := serve(mustGate(t, cfg).Middleware(http.NotFoundHandler()), tc.r)
		want := `resource_metadata="` + tc.origin + `/.well-known/oauth-protected-resource/mcp"`
		if !strings.HasSuffix(w.Header().Get(headerChallenge), want) {
			t.Errorf("challenge = %q, want the suffix %q", w.Header().Get(headerChallenge), want)
		}
	}
}

// serveRequire runs Require(checks...) for a request of any method, here OPTIONS,
// carrying id.
func serveRequire(t *testing.T, g *Gate, id *Identity, checks ...Capability) *httptest.ResponseRecorder {
	t.Helper()
	h := g.Require(checks...)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	r := newReq(t, http.MethodOptions, "http://api.example/tool", http.NoBody)
	if id != nil {
		r = r.WithContext(WithIdentity(r.Context(), id))
	}
	return serve(h, r)
}

func TestGateRequire(t *testing.T) {
	g := mustGate(t, validOAuth())
	meta := `resource_metadata="http://api.example/.well-known/oauth-protected-resource/tool"`
	id := scoped(testRead)
	tests := []struct {
		name   string
		id     *Identity
		checks []Capability
		status int
		header string
	}{
		{"no identity", nil, []Capability{HasAllScopes(testRead)}, http.StatusUnauthorized,
			`Bearer realm="restricted", ` + meta},
		{"zero checks", id, nil, http.StatusNoContent, ""},
		{"passing", id, []Capability{HasAllScopes(testRead), HasSubject(testUser)}, http.StatusNoContent, ""},
		{"scope", id, []Capability{HasAllScopes(testRead), HasAllScopes(testRead, testWrite)}, http.StatusForbidden,
			`Bearer realm="restricted", error="insufficient_scope", error_description="missing required scope", ` +
				`scope="` + testReadW + `", ` + meta},
		{"empty scope", id, []Capability{HasAllScopes("")}, http.StatusForbidden,
			`Bearer realm="restricted", error="insufficient_scope", error_description="missing required scope", ` +
				meta},
		{"other, then scope", id, []Capability{HasSubject(testAdmin), HasAllScopes(testWrite)}, http.StatusForbidden,
			""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := serveRequire(t, g, tc.id, tc.checks...)
			if w.Code != tc.status || w.Header().Get(headerChallenge) != tc.header {
				t.Fatalf("Require = %d %q, want %d %q", w.Code, w.Header().Get(headerChallenge), tc.status,
					tc.header)
			}
		})
	}
}

// TestGateRequireDenyAllocs denies with the refusals Require builds once: what
// remains is the header, and in ModeOAuth the metadata URL of the request and
// the challenge naming it, X-Forwarded-Proto read in any case without a copy.
func TestGateRequireDenyAllocs(t *testing.T) {
	bare := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	identified := bare.WithContext(WithIdentity(bare.Context(), &Identity{mode: ModeBearer}))
	upper := bare.Clone(bare.Context())
	upper.Header.Set("X-Forwarded-Proto", "HTTPS")
	trusting := validOAuth()
	trusting.OAuth.TrustForwardedProto = true
	w := newBenchWriter()
	for _, tc := range []struct {
		cfg    *Config
		r      *http.Request
		status int
		allocs float64
		what   string
	}{
		{staticConfigs()[ModeBearer], bare, http.StatusUnauthorized, 1, "missing identity"},
		{staticConfigs()[ModeBearer], identified, http.StatusForbidden, 1, "failed check"},
		{validOAuth(), identified, http.StatusForbidden, 1, "failed OAuth check"},
		{validOAuth(), bare, http.StatusUnauthorized, oauthDenyAllocs, "missing OAuth identity"},
		{trusting, upper, http.StatusUnauthorized, oauthDenyAllocs, "forwarded HTTPS"},
	} {
		h := mustGate(t, tc.cfg).Require(HasMode(ModeAPIKey))(http.NotFoundHandler())
		t.Run(tc.what, func(t *testing.T) {
			assertAllocs(t, tc.allocs, func() {
				w.reset()
				h.ServeHTTP(w, tc.r)
				if w.status != tc.status {
					t.Fatalf("Require(%s) = %d, want %d", tc.what, w.status, tc.status)
				}
			})
		})
	}
}

func TestGateRequireCopiesChecks(t *testing.T) {
	g := mustGate(t, validOAuth())
	checks := []Capability{HasAllScopes(testRead)}
	mw := g.Require(checks...)
	checks[0] = HasAllScopes(testAdmin)
	h := mw(http.NotFoundHandler())
	r := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	w := serve(h, r.WithContext(WithIdentity(r.Context(), scoped(testRead))))
	if w.Code != http.StatusNotFound {
		t.Fatalf("Require = %d, want 404 from next: the checks were copied", w.Code)
	}
}

// TestGateRequireStaticModes denies with the challenge of its own gate, even once a
// gate of another realm requires the same Capability.
func TestGateRequireStaticModes(t *testing.T) {
	write := HasAllScopes(testWrite)
	h := mustGate(t, staticConfigs()[ModeBearer]).Require(write)(http.NotFoundHandler())
	mustGate(t, realmConfig(t, ModeBearer, "other")).Require(write)
	r := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	w := serve(h, r.WithContext(WithIdentity(r.Context(), scoped(testRead))))
	want := `Bearer realm="restricted", error="insufficient_scope", ` +
		`error_description="missing required scope", scope="` + testWrite + `"`
	if w.Code != http.StatusForbidden || w.Header().Get(headerChallenge) != want ||
		w.Body.String() != "forbidden\n" {
		t.Fatalf("Require = %d %q %q, want 403 %q", w.Code, w.Header().Get(headerChallenge), w.Body.String(), want)
	}
}

// TestGateRequireWithoutChallenge denies without a challenge what no credential of the
// mode would change, and serves an identity when nothing more is required.
func TestGateRequireWithoutChallenge(t *testing.T) {
	for mode, check := range map[Mode]Capability{
		ModeBearer: HasSubject(testAdmin), ModeAPIKey: HasAllScopes(testWrite),
	} {
		g := mustGate(t, staticConfigs()[mode])
		if w := serveRequire(t, g, scoped()); w.Code != http.StatusNoContent {
			t.Errorf("Require() of an identity in %s = %d, want it served", mode, w.Code)
		}
		w := serveRequire(t, g, scoped(), check)
		if w.Code != http.StatusForbidden || w.Header().Values(headerChallenge) != nil {
			t.Errorf("Require in %s = %d %v, want 403 without a challenge", mode, w.Code, w.Header())
		}
	}
	for _, cfg := range []*Config{{Mode: ModeNone}, staticConfigs()[ModeMTLS]} {
		w := serveRequire(t, mustGate(t, cfg), nil)
		if w.Code != http.StatusForbidden || w.Header().Values(headerChallenge) != nil {
			t.Errorf("Require without an identity in %s = %d %v, want 403 without a challenge", cfg.Mode, w.Code,
				w.Header())
		}
	}
}

func TestGateCheckHandler(t *testing.T) {
	const subject = "svc one"
	g := mustGate(t, &Config{Mode: ModeMTLS, MTLS: MTLSConfig{AllowedSubjects: []string{subject}}})
	h := g.CheckHandler()
	w := serve(h, verifiedMTLSRequest(t, testCert(subject)))
	hd := w.Header()
	if w.Code != http.StatusOK || hd.Get(headerCacheControl) != "no-store" || hd.Get(headerSubject) != subject ||
		hd.Get(headerMethod) != "mtls" || hd.Values(headerScopes) != nil {
		t.Fatalf("CheckHandler = %d %v, want 200 no-store with the subject %s and no scopes", w.Code, hd, subject)
	}
	bare := newReq(t, http.MethodOptions, pathRoot, http.NoBody)
	w = serve(h, bare.WithContext(WithIdentity(bare.Context(), &Identity{subject: subject})))
	hd = w.Header()
	if w.Code != http.StatusForbidden || hd.Get(headerCacheControl) != "no-store" || hd.Get(headerSubject) != "" {
		t.Fatalf("CheckHandler of a bare request that holds an identity = %d %v, want 403 no-store without a subject",
			w.Code, w.Header())
	}
}

// unavailableKeys returns an OAuth Config whose JWKS endpoint answers 500.
func unavailableKeys(tb testing.TB) *Config {
	tb.Helper()
	down := newJWKSServer(tb, nil)
	down.set(http.StatusInternalServerError, nil)
	return &Config{Mode: ModeOAuth, HTTPClient: down.client(), OAuth: OAuthConfig{Issuer: testIssuerURL,
		Audience: testMCPServer, JWKSURL: testJWKSURL}}
}

// TestGateConcurrent admits a request of each mode in several goroutines at once and
// refuses a bare, wrong, malformed and unscoped one, and one short of an identity or of
// a check, through every way a Gate checks them, the mode in X-Auth-Method.
func TestGateConcurrent(t *testing.T) {
	bare, keyed := newReq(t, http.MethodGet, pathRoot, http.NoBody), newReq(t, http.MethodGet, pathRoot, http.NoBody)
	keyed.Header.Set(defaultKeyHeader, testLongSecret)
	wrong := verifiedMTLSRequest(t, testCert("other"))
	wrong.Header.Set(headerAuthorization, "Bearer other")
	malformed, unscoped := bearerRequest(t, "a b"), bearerRequest(t, oauthToken(t, testWrite))
	pin := sha256.Sum256(testCert(testCN).RawSubjectPublicKeyInfo)
	cfgs, oauth := staticConfigs(), validOAuth()
	oauth.OAuth.RequiredScopes = []string{testRead}
	for cfg, r := range map[*Config]*http.Request{
		cfgs[ModeNone]:   bare,
		cfgs[ModeBearer]: bearerRequest(t, testLongSecret),
		cfgs[ModeAPIKey]: keyed,
		cfgs[ModeMTLS]:   verifiedMTLSRequest(t, testCert(testCN)),
		oauth:            bearerRequest(t, oauthToken(t, testRead)),
		{Mode: ModeMTLS, MTLS: MTLSConfig{AllowedSPKIPins: [][]byte{pin[:]}}}: mtlsRequest(t, testCert(testCN)),
	} {
		mode, g := cfg.Mode, mustGate(t, cfg)
		check := g.CheckHandler()
		h := g.Middleware(g.Require(HasMode(mode))(check))
		refused := []struct {
			h http.Handler
			r *http.Request
		}{
			{h, bare}, {check, wrong}, {check, malformed}, {check, unscoped}, {g.Require()(check), r},
			{g.Middleware(g.Require(HasMode(""))(check)), r},
		}
		atOnce(func() {
			id, err := g.Authenticate(r)
			if w := serve(h, r); err != nil || id.Mode() != mode || w.Code != http.StatusOK ||
				w.Header().Get(headerMethod) != string(mode) {
				t.Errorf("%s: Authenticate = %+v, %v, handlers = %d %v, want its identity and 200 with X-Auth-Method",
					mode, id, err, w.Code, w.Header())
			}
			_, err = g.Authenticate(wrong)
			for i, tc := range refused {
				if w := serve(tc.h, tc.r); (err == nil || w.Code == http.StatusOK) && mode != ModeNone {
					t.Errorf("%s: Authenticate of a wrong request = %v, refusal %d = %d, want no 200", mode, err, i,
						w.Code)
				}
			}
		})
	}
}

// TestGateCheckHandlerDenyAllocs refuses a static bearer token without
// reading X-Original-URI, which only an OAuth challenge names.
func TestGateCheckHandlerDenyAllocs(t *testing.T) {
	h := mustGate(t, staticConfigs()[ModeBearer]).CheckHandler()
	r := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+testLongSecret[1:]+wrongByte)
	r.Header.Set(headerOriginalURI, "/mcp/tools")
	w := newBenchWriter()
	assertAllocs(t, denyAllocs, func() {
		w.reset()
		h.ServeHTTP(w, r)
		if w.status != http.StatusUnauthorized {
			t.Fatalf("CheckHandler = %d, want 401", w.status)
		}
	})
}

// TestGateCheckHandlerScopes answers the scopes a token grants, each header holding
// values of its own.
func TestGateCheckHandlerScopes(t *testing.T) {
	h := mustGate(t, validOAuth()).CheckHandler()
	r := bearerRequest(t, oauthToken(t, testReadW))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	hd := w.Header()
	if w.Code != http.StatusOK || hd.Get(headerScopes) != testReadW || hd.Get(headerSubject) != testUser ||
		hd.Get(headerMethod) != string(ModeOAuth) {
		t.Fatalf("CheckHandler(scope %q) = %d %v, want 200 with the scopes of %s", testReadW, w.Code, hd, testUser)
	}
	checkOwnValues(t, hd, headerCacheControl, headerSubject, headerMethod, headerScopes)
}

// checkOwnValues adds a value to each named header of h in turn and requires
// every header to keep its own values.
func checkOwnValues(t *testing.T, h http.Header, names ...string) {
	t.Helper()
	answered := h.Clone()
	for _, name := range names {
		h.Add(name, wrongByte)
	}
	for _, name := range names {
		if got := h.Values(name); len(got) != 2 || got[0] != answered.Get(name) || got[1] != wrongByte {
			t.Fatalf("%s after an Add to each header = %q, want [%s x]", name, got, answered.Get(name))
		}
	}
}

// serveMux answers r through a mux on which g mounted endpoints.
func serveMux(t *testing.T, g *Gate, r *http.Request, endpoints ...string) (
	w *httptest.ResponseRecorder, doc map[string]any,
) {
	t.Helper()
	mux, given := http.NewServeMux(), slices.Clone(endpoints)
	g.Mount(mux, endpoints...)
	if !slices.Equal(endpoints, given) {
		t.Fatalf("Mount leaves its endpoints %q, want them as given: %q", endpoints, given)
	}
	w = serve(mux, r)
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatalf("Unmarshal(%q) = %v, want a JSON document", w.Body.String(), err)
		}
	}
	return w, doc
}

func TestGateMount(t *testing.T) {
	cfg := validOAuth()
	cfg.OAuth.RequiredScopes = []string{testRead}
	cfg.OAuth.Resource = ResourceConfig{Name: testRealm, Documentation: testIssuerURL}
	g := mustGate(t, cfg)
	for path, resource := range map[string]string{
		pathResourceMetadata:                "http://api.example/mcp",
		pathResourceMetadata + "/v2":        "http://api.example/v2",
		pathResourceMetadata + "/v2/":       "http://api.example/v2/",
		pathResourceMetadata + testToolPath: "http://api.example" + testToolPath,
		pathResourceMetadata + "/last":      "http://api.example/last",
	} {
		r := newReq(t, http.MethodGet, testAPIOrigin+path, http.NoBody)
		w, doc := serveMux(t, g, r, testEndpoint, "v2", testEndpoint, "/v2/", "/last")
		want := fmt.Sprint(map[string]any{
			memberResource: resource, "authorization_servers": []any{testIssuerURL},
			"scopes_supported":         []any{testRead},
			"bearer_methods_supported": []any{testBearerMethod}, "resource_name": testRealm,
			"resource_documentation": testIssuerURL,
		})
		if w.Code != http.StatusOK || fmt.Sprint(doc) != want ||
			w.Header().Get(headerCacheControl) != "private, max-age=300" {
			t.Fatalf("GET %s = %d %v, want 200 %s", path, w.Code, doc, want)
		}
	}
	bare := newReq(t, http.MethodGet, testAPIOrigin+pathResourceMetadata, http.NoBody)
	for _, tc := range []struct {
		path      string
		endpoints []string
	}{{"", nil}, {"", []string{pathRoot, testEndpoint}}, {"/v2/", []string{"/v2/", testEndpoint}}} {
		if w, doc := serveMux(t, g, bare, tc.endpoints...); doc[memberResource] != testAPIOrigin+tc.path {
			t.Errorf("GET %s under %q = %d %v, want the resource %s", pathResourceMetadata, tc.endpoints, w.Code, doc,
				testAPIOrigin+tc.path)
		}
	}
	w, _ := serveMux(t, g, newReq(t, http.MethodGet, testAPIOrigin+testServerMetadata, http.NoBody), testEndpoint)
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET server metadata without a facade = %d, want 404", w.Code)
	}
}

// TestGateMountIdentifier names the configured identifier for any path, and without one
// the path below the public URL, beside the servers and the scopes the gate has.
func TestGateMountIdentifier(t *testing.T) {
	const identifier, server, other = "https://resource.example", "https://as.example", "https://as.example/2"
	for _, tc := range []struct{ identifier, public, resource string }{
		{identifier, testPublicURL, identifier}, {identifier, "", identifier},
		{"", testPublicURL, testPublicURL + testEndpoint},
	} {
		for _, listed := range []bool{true, false} {
			cfg := validOAuth()
			cfg.OAuth.Issuer, cfg.OAuth.PublicURL = testNameIssuer, tc.public
			cfg.OAuth.Resource.Identifier = tc.identifier
			want := map[string]any{memberResource: tc.resource, "bearer_methods_supported": []any{testBearerMethod}}
			if listed {
				cfg.OAuth.Resource.AuthorizationServers = []string{server, other}
				cfg.OAuth.RequiredScopes, cfg.OAuth.Resource.Name = []string{testRead}, testRealm
				want["authorization_servers"], want["scopes_supported"] = []any{server, other}, []any{testRead}
				want["resource_name"] = testRealm
			}
			r := newReq(t, http.MethodGet, pathResourceMetadata+testEndpoint, http.NoBody)
			if _, doc := serveMux(t, mustGate(t, cfg), r, testEndpoint); fmt.Sprint(doc) != fmt.Sprint(want) {
				t.Errorf("doc with the identifier %q and the public URL %q = %v, want %v", tc.identifier, tc.public,
					doc, want)
			}
		}
	}
}

// TestGateMountFacade serves each route from several goroutines at once, for a facade
// with a secret and a scope prefix and for one without.
func TestGateMountFacade(t *testing.T) {
	confidential := facadeConfig(newFakeIDP(t))
	public := facadeConfig(newFakeIDP(t))
	public.OAuth.Facade = FacadeConfig{ClientID: testFacadeClient}
	muxes := []*http.ServeMux{facadeMux(t, confidential), facadeMux(t, public)}
	for _, tc := range []struct {
		method, path, body string
		code               int
	}{
		{http.MethodGet, pathResourceMetadata, "", http.StatusOK},
		{http.MethodGet, testServerMetadata, "", http.StatusOK},
		{http.MethodPost, pathRegister, `{"redirect_uris":["http://127.0.0.1:1/cb"]}`, http.StatusCreated},
		{http.MethodGet, pathAuthorize + "?" + claudeAuthorizeQuery().Encode(), "", http.StatusFound},
		{http.MethodGet, pathAuthorize, "", http.StatusBadRequest},
		{http.MethodPost, pathToken, codeExchange().Encode(), http.StatusOK},
		{http.MethodPost, pathToken, "", http.StatusBadRequest},
		{http.MethodPost, pathAuthorize, "", http.StatusMethodNotAllowed},
		{http.MethodGet, pathToken, "", http.StatusMethodNotAllowed},
		{http.MethodGet, pathRegister, "", http.StatusMethodNotAllowed},
		{http.MethodPost, testServerMetadata, "", http.StatusMethodNotAllowed},
		{http.MethodPost, pathResourceMetadata + testEndpoint, "", http.StatusMethodNotAllowed},
	} {
		atOnce(func() {
			for i, mux := range muxes {
				r := newReq(t, tc.method, tc.path, strings.NewReader(tc.body))
				r.Header.Set(headerContentType, oauthwire.FormContentType)
				if w := serve(mux, r); w.Code != tc.code {
					t.Errorf("%s %s of the facade %d = %d, want %d", tc.method, tc.path, i, w.Code, tc.code)
				}
			}
		})
	}
}

// heldWriter runs meanwhile before it keeps the body it is given.
type heldWriter struct {
	http.ResponseWriter

	meanwhile func()
	body      string
}

func (w *heldWriter) Write(p []byte) (int, error) {
	w.meanwhile()
	w.body += string(p)
	return len(p), nil
}

// TestGateMountOverlappingAnswers serves a request while the answer to another is sent:
// each document names the host of its own request.
func TestGateMountOverlappingAnswers(t *testing.T) {
	const outer, inner = "outer.example", "inner.example"
	mux := facadeMux(t, facadeConfig(newFakeIDP(t)))
	for path, method := range map[string]string{
		pathResourceMetadata: http.MethodGet, testServerMetadata: http.MethodGet, pathRegister: http.MethodPost,
	} {
		request := func(host string) *http.Request {
			body := `{"redirect_uris":["https://` + host + `/cb"]}`
			return newReq(t, method, "https://"+host+path, strings.NewReader(body))
		}
		atOnce(func() {
			w, second := &heldWriter{ResponseWriter: httptest.NewRecorder()}, ""
			w.meanwhile = func() { second = serve(mux, request(inner)).Body.String() }
			mux.ServeHTTP(w, request(outer))
			if !strings.Contains(w.body, outer) || !strings.Contains(second, inner) {
				t.Errorf("%s %s to %s and %s = %s and %s, want each named", method, path, outer, inner, w.body, second)
			}
		})
	}
}

// TestGateMountAllocs answers each document at a fixed cost, its buffer back in the
// pool.
func TestGateMountAllocs(t *testing.T) {
	mux := facadeMux(t, facadeConfig(newFakeIDP(t)))
	for path, want := range map[string]float64{pathResourceMetadata: 14, testServerMetadata: 15, pathRegister: 16} {
		method := http.MethodGet
		if path == pathRegister {
			method = http.MethodPost
		}
		r := newReq(t, method, testMCPOrigin+path, http.NoBody)
		assertAllocs(t, want, func() {
			r.Body = io.NopCloser(strings.NewReader(`{"redirect_uris":["https://claude.ai/cb"]}`))
			mux.ServeHTTP(httptest.NewRecorder(), r)
		})
	}
}

func TestGateMountIgnoresStaticModes(t *testing.T) {
	for mode, cfg := range staticConfigs() {
		if mode == ModeOAuth {
			continue
		}
		w, _ := serveMux(t, mustGate(t, cfg), newReq(t, http.MethodGet, pathResourceMetadata, http.NoBody),
			testEndpoint)
		if w.Code != http.StatusNotFound {
			t.Errorf("GET metadata in %s = %d, want 404", mode, w.Code)
		}
	}
}

// TestNewSharesIssuer serves an issuer whose metadata both the key source
// and the facade need: one discovery serves both.
func TestNewSharesIssuer(t *testing.T) {
	priv := testRSAKey()
	jwks := jwksDocument(t, publicJWK(t, priv, map[string]any{memberKid: "r"}))
	idp := newFakeIDP(t)
	idp.doc = func() (int, string) {
		return http.StatusOK, `{"issuer":"` + testIDPIssuer + `","authorization_endpoint":"` + testIDPAuthorize +
			`","token_endpoint":"` + testIDPToken + `","jwks_uri":"https://` + testIDPHost + `/tenant/keys"}`
	}
	keys := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write(jwks); err != nil {
			t.Errorf("Write = %v, want nil", err)
		}
	})
	mux := http.NewServeMux()
	mux.Handle("/tenant/keys", keys)
	mux.Handle(pathRoot, idp)
	cfg := facadeConfig(idp)
	cfg.HTTPClient = &http.Client{Transport: hostTransport{testIDPHost: mux}}
	cfg.OAuth.HMACSecret = secret.Value{}
	g := mustGate(t, cfg)
	claims := claimsWith(map[string]any{claimIss: testIDPIssuer, claimExp: time.Now().Add(time.Hour).Unix(),
		claimScope: testScopeMemory})
	r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+signToken(t, algRS256, priv, "r", claims))
	if id, err := g.Authenticate(r); err != nil || id.Subject() != testUser {
		t.Fatalf("Authenticate = %v, %v, want %s", id, err, testUser)
	}
	if _, err := g.authServer.endpoints(t.Context()); err != nil {
		t.Fatalf("endpoints = %v, want the discovered endpoints", err)
	}
	if n := idp.discoveries.Load(); n != 1 {
		t.Fatalf("discoveries = %d, want 1 shared by the keys and the facade", n)
	}
}

func ExampleNew() {
	gate, err := New(&Config{Mode: ModeBearer, Bearer: BearerConfig{Token: secret.New(testLongSecret)}})
	if err != nil {
		fmt.Println(err)
		return
	}
	api := gate.Middleware(gate.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := IdentityFromContext(r.Context())
		w.Header().Set("X-Subject", id.Subject())
	})))
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, pathRoot, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+testLongSecret)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, r)
	fmt.Println(w.Code, w.Header().Get("X-Subject"))
	// Output: 200 static-bearer
}

// ExampleGate_Mount guards /mcp in ModeOAuth and serves its protected
// resource metadata.
func ExampleGate_Mount() {
	mcpHandler := http.NotFoundHandler()
	gate, err := New(&Config{
		Mode: ModeOAuth,
		OAuth: OAuthConfig{
			Issuer:         "https://login.example.com/tenant",
			Audience:       "api://orders",
			RequiredScopes: []string{"orders.read"},
		},
	})
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.Handle("/mcp", gate.Middleware(mcpHandler))
	gate.Mount(mux, "/mcp") // protected resource metadata for /mcp
	for _, path := range []string{"/mcp", "/.well-known/oauth-protected-resource/mcp"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet,
			"https://api.example"+path, http.NoBody))
		fmt.Println(path, w.Code)
	}
	// Output:
	// /mcp 401
	// /.well-known/oauth-protected-resource/mcp 200
}

// ExampleGate_Require admits only OAuth identities that hold the admin scope
// and the tenant claim acme; a request without a token gets 401.
func ExampleGate_Require() {
	adminHandler := http.NotFoundHandler()
	gate, err := New(validOAuth())
	if err != nil {
		log.Fatal(err)
	}
	admin := gate.Middleware(gate.Require(
		HasMode(ModeOAuth),
		HasAllScopes("admin"),
		HasClaim("tenant", "acme"),
	)(adminHandler))
	w := httptest.NewRecorder()
	admin.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, pathRoot, http.NoBody))
	fmt.Println(w.Code)
	// Output: 401
}

// ExampleGate_CheckHandler answers an nginx auth_request subrequest.
func ExampleGate_CheckHandler() {
	gate, err := New(&Config{Mode: ModeBearer, Bearer: BearerConfig{Token: secret.New(testLongSecret)}})
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/check", gate.CheckHandler())
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/auth/check", http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+testLongSecret)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	fmt.Println(w.Code, w.Header().Get(headerSubject))
	// Output: 200 static-bearer
}

func TestGateCheckHandlerAllocs(t *testing.T) {
	h := mustGate(t, staticConfigs()[ModeBearer]).CheckHandler()
	r := newReq(t, http.MethodGet, pathRoot, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+testLongSecret)
	w := newBenchWriter()
	// One allocation: the array the identity headers share.
	assertAllocs(t, 1, func() {
		w.reset()
		h.ServeHTTP(w, r)
		if w.status != http.StatusOK {
			t.Fatalf("CheckHandler(bearer) = %d, want 200", w.status)
		}
	})
}

func BenchmarkGateCheckHandler(b *testing.B) {
	for _, tc := range []struct {
		name, credential string
		cfg              *Config
		status           int
	}{
		{"bearer", testLongSecret, staticConfigs()[ModeBearer], http.StatusOK},
		{"oauth", benchToken(b, benchReadW), benchOAuth(), http.StatusOK},
		{"bearer deny", testLongSecret[1:] + wrongByte, staticConfigs()[ModeBearer], http.StatusUnauthorized},
		{"oauth deny", malformedJWT, benchOAuth(), http.StatusUnauthorized},
	} {
		h := mustGate(b, tc.cfg).CheckHandler()
		r := newReq(b, http.MethodGet, pathRoot, http.NoBody)
		r.Header.Set(headerAuthorization, "Bearer "+tc.credential)
		w := newBenchWriter()
		b.Run(tc.name, func(b *testing.B) {
			h.ServeHTTP(w, r)
			if w.status != tc.status || (w.status == http.StatusOK) == (w.headers.Get(headerSubject) == "") {
				b.Fatalf("CheckHandler = %d %v, want %d with a subject only on 200", w.status, w.headers, tc.status)
			}
			b.ReportAllocs()
			for b.Loop() {
				w.reset()
				h.ServeHTTP(w, r)
			}
		})
	}
}

func BenchmarkGateRequire(b *testing.B) {
	g := mustGate(b, benchOAuth())
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	bare := newReq(b, http.MethodGet, testEndpoint, http.NoBody)
	identified := bare.WithContext(WithIdentity(bare.Context(), benchIdentity()))
	for _, bc := range []struct {
		name   string
		check  Capability
		r      *http.Request
		status int
	}{
		{"any scope", HasAnyScope("write", benchRead), identified, 0},
		{"all scopes", HasAllScopes(benchRead), identified, 0},
		{"deny", HasMode(ModeBearer), identified, http.StatusForbidden},
		{"no identity", HasAllScopes(benchRead), bare, http.StatusUnauthorized},
	} {
		h := g.Require(bc.check)(next)
		w := newBenchWriter()
		b.Run(bc.name, func(b *testing.B) {
			h.ServeHTTP(w, bc.r)
			if w.status != bc.status {
				b.Fatalf("Require = %d, want %d", w.status, bc.status)
			}
			b.ReportAllocs()
			for b.Loop() {
				w.reset()
				h.ServeHTTP(w, bc.r)
			}
		})
	}
}

func BenchmarkGateMiddleware(b *testing.B) {
	admitted := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { admitted = true })
	for _, tc := range []struct {
		name, credential string
		cfg              *Config
		status           int
	}{
		{"accept", benchToken(b, benchRead), benchOAuth(), 0},
		{"deny", malformedJWT, benchOAuth(), http.StatusUnauthorized},
		{"static deny", testLongSecret[1:] + wrongByte, staticConfigs()[ModeBearer], http.StatusUnauthorized},
	} {
		h := mustGate(b, tc.cfg).Middleware(next)
		r := newReq(b, http.MethodGet, testEndpoint, http.NoBody)
		r.Header.Set(headerAuthorization, "Bearer "+tc.credential)
		w := newBenchWriter()
		b.Run(tc.name, func(b *testing.B) {
			admitted = false
			h.ServeHTTP(w, r)
			if w.status != tc.status || admitted != (tc.status == 0) {
				b.Fatalf("Middleware = %d admitted %v, want %d", w.status, admitted, tc.status)
			}
			b.ReportAllocs()
			for b.Loop() {
				w.reset()
				h.ServeHTTP(w, r)
			}
		})
	}
}

func BenchmarkGateAuthenticate(b *testing.B) {
	for _, tc := range []struct {
		name, credential string
		cfg              *Config
		want             error
	}{
		{"static token", testLongSecret, staticConfigs()[ModeBearer], nil},
		{"OAuth token", benchToken(b, benchRead), benchOAuth(), nil},
		{"malformed token", malformedJWT, benchOAuth(), ErrInvalidCredentials},
	} {
		g := mustGate(b, tc.cfg)
		r := newReq(b, http.MethodGet, testEndpoint, http.NoBody)
		r.Header.Set(headerAuthorization, "Bearer "+tc.credential)
		b.Run(tc.name, func(b *testing.B) {
			if _, err := g.Authenticate(r); !errors.Is(err, tc.want) {
				b.Fatalf("Authenticate = %v, want %v", err, tc.want)
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, err := g.Authenticate(r); !errors.Is(err, tc.want) {
					b.Fatalf("Authenticate = %v, want %v", err, tc.want)
				}
			}
		})
	}
}

// TestGateAuthenticateAllocs pins what admitting and refusing a credential
// costs: nothing for a static token or its refusal, verifiedTokenAllocs for an OAuth
// token, and for a refused one, whose refusal is built once, its decoded text.
func TestGateAuthenticateAllocs(t *testing.T) {
	typed := validOAuth()
	typed.OAuth.RequireAccessTokenType = true
	expired := signToken(t, algHS256, []byte(testLongSecret), "", claimsWith(map[string]any{
		claimExp: time.Now().Add(-time.Hour).Unix(),
	}))
	rs256 := segment(`{"alg":"RS256"}`) + jwsSeparator + segment(emptyObject) + jwsSeparator + segment("sig")
	unsigned := func(header string) string {
		return segment(header) + jwsSeparator + segment(emptyObject) + jwsSeparator + segment("sig")
	}
	signed := func(payload string) string {
		return signRaw(t, algHS256, []byte(testLongSecret), `{"alg":"HS256"}`, payload)
	}
	for _, tc := range []struct {
		name, credential string
		cfg              *Config
		allocs           float64
		want             error
	}{
		{"static token", testLongSecret, staticConfigs()[ModeBearer], 0, nil},
		{"OAuth token", oauthToken(t, testRead), validOAuth(), verifiedTokenAllocs, nil},
		{"wrong token", testLongSecret[1:] + wrongByte, staticConfigs()[ModeBearer], 0, ErrInvalidCredentials},
		{"malformed token", malformedJWT, validOAuth(), 0, ErrInvalidCredentials},
		{"token of another mode", rs256, validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"header no JSON object", unsigned(`{"alg":"HS256",}`), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"alg no string", unsigned(`{"alg":1}`), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"claims no JSON object", signed(`{"iss":`), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"iss no string", signed(`{"iss":1}`), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"no subject", signed(mustJSON(t, claimsWith(map[string]any{
			claimSub: nil, claimExp: time.Now().Add(time.Hour).Unix(),
		}))), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"subject no header value", signed(mustJSON(t, claimsWith(map[string]any{
			claimSub: " u", claimExp: time.Now().Add(time.Hour).Unix(),
		}))), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"scope no scope token", signed(mustJSON(t, claimsWith(map[string]any{
			claimScope: "caf\u00e9", claimExp: time.Now().Add(time.Hour).Unix(),
		}))), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"scp no scope token", signed(mustJSON(t, claimsWith(map[string]any{
			claimScope: nil, claimScp: "caf\u00e9", claimExp: time.Now().Add(time.Hour).Unix(),
		}))), validOAuth(), decodedTextAllocs, ErrInvalidCredentials},
		{"untyped token", oauthToken(t, testRead), typed, decodedTextAllocs, ErrInvalidCredentials},
		{"expired token", expired, validOAuth(), decodedTextAllocs, ErrTokenExpired},
		{"keys unavailable", signToken(t, algRS256, []byte(testLongSecret), "k", testClaims()),
			unavailableKeys(t), decodedTextAllocs, ErrKeysUnavailable},
	} {
		g := mustGate(t, tc.cfg)
		r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
		r.Header.Set(headerAuthorization, "Bearer "+tc.credential)
		t.Run(tc.name, func(t *testing.T) {
			assertAllocs(t, tc.allocs, func() {
				if _, err := g.Authenticate(r); !errors.Is(err, tc.want) {
					t.Fatalf("Authenticate = %v, want %v", err, tc.want)
				}
			})
		})
	}
}

// TestGateAuthenticateBytes refuses the longest token for a few times its bytes.
func TestGateAuthenticateBytes(t *testing.T) {
	g := mustGate(t, validOAuth())
	head, tail := segment(`{"alg":"HS256"}`)+jwsSeparator, jwsSeparator+segment("sig")
	r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+head+strings.Repeat("A", maxTokenSize-len(head)-len(tail))+tail)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := g.Authenticate(r)
	runtime.ReadMemStats(&after)
	const most = 8 * maxTokenSize
	if took := after.TotalAlloc - before.TotalAlloc; !errors.Is(err, errSignature) || took > most {
		t.Fatalf("Authenticate = %v for %d bytes, want %v for %d at most", err, took, errSignature, most)
	}
}

// TestGateMiddlewareAllocs pins what Middleware adds to admitting a static
// token: the context that carries the identity and the request bound to it.
func TestGateMiddlewareAllocs(t *testing.T) {
	admitted := false
	h := mustGate(t, staticConfigs()[ModeBearer]).Middleware(http.HandlerFunc(func(http.ResponseWriter,
		*http.Request) {
		admitted = true
	}))
	r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+testLongSecret)
	w := newBenchWriter()
	assertAllocs(t, 2, func() {
		admitted = false
		h.ServeHTTP(w, r)
		if !admitted {
			t.Fatalf("Middleware = %d, want the request admitted", w.status)
		}
	})
}

// TestGateMountPatterns serves the metadata of every path that a wildcard, {$} or empty
// endpoint pattern matches and of its sub-paths, reads a method, a host or a lone ...}
// as path text, and panics as ServeMux.Handle does on a pattern the mux refuses.
func TestGateMountPatterns(t *testing.T) {
	g := mustGate(t, validOAuth())
	for _, tc := range []struct {
		endpoint, path string
		resource       any
	}{
		{"/{tenant}/mcp", "/a/mcp", testAPIOrigin + "/a/mcp"},
		{"/{tenant}/mcp", "/b/mcp/tools", testAPIOrigin + "/b/mcp/tools"},
		{"/{tenant}/mcp", "/a/other", nil},
		{"/v/{id}", "/v/7/x/", testAPIOrigin + "/v/7/x/"},
		{"/x/{$}", "/x/y", testAPIOrigin + "/x/y"},
		{"/files/{path...}", "/files/a/b", testAPIOrigin + "/files/a/b"},
		{"/files/{path...}", "/other", nil},
		{"", "/other", testAPIOrigin + "/other"},
		{"/x...}", "/x...%7D/y", testAPIOrigin + "/x...%7D/y"},
		{"POST /mcp", "/POST%20/mcp", testAPIOrigin + "/POST%20/mcp"},
		{"POST /mcp", testEndpoint, nil},
		{"api.example/mcp", "/api.example/mcp", testAPIOrigin + "/api.example/mcp"},
		{"api.example/mcp", testEndpoint, nil},
	} {
		r := newReq(t, http.MethodGet, testAPIOrigin+pathResourceMetadata+tc.path, http.NoBody)
		w, doc := serveMux(t, g, r, tc.endpoint)
		if doc[memberResource] != tc.resource {
			t.Errorf("GET %s under %s = %d %v, want resource %v", tc.path, tc.endpoint, w.Code, doc, tc.resource)
		}
	}
	held := http.NewServeMux()
	g.Mount(held, testEndpoint)
	bare := "GET " + pathResourceMetadata
	for _, tc := range []struct {
		name       string
		mount, mux func()
	}{
		{"/x/{$}/y", func() { g.Mount(http.NewServeMux(), "/x/{$}/y") }, func() {
			http.NewServeMux().Handle(bare+"/x/{$}/y", http.NotFoundHandler())
		}},
		{testEndpoint + " again", func() { g.Mount(held, testEndpoint) }, func() {
			mux := http.NewServeMux()
			mux.Handle(bare, http.NotFoundHandler())
			mux.Handle(bare, http.NotFoundHandler())
		}},
	} {
		if got, want := muxPanic(tc.mount), muxPanic(tc.mux); got == "" || got != want {
			t.Errorf("Mount(%s) panics with %q, want the panic of ServeMux.Handle, %q", tc.name, got, want)
		}
	}
}

// registrationSite matches each registration site a ServeMux panic names.
var registrationSite = regexp.MustCompile(` \(registered at [^)]*\)`)

// muxPanic returns the text of what f panics with, without the registration
// sites it names, or "" when f returns.
func muxPanic(f func()) (text string) {
	defer func() {
		if p := recover(); p != nil {
			text = registrationSite.ReplaceAllString(fmt.Sprint(p), "")
		}
	}()
	f()
	return ""
}

// TestGateMiddlewareScopeDenyAllocs refuses a token lacking two required
// scopes for what any verified token and OAuth refusal cost: the scope text
// of the challenge is joined once, by New.
func TestGateMiddlewareScopeDenyAllocs(t *testing.T) {
	cfg := validOAuth()
	cfg.OAuth.RequiredScopes = []string{testRead, testWrite}
	h := mustGate(t, cfg).Middleware(http.NotFoundHandler())
	r := newReq(t, http.MethodGet, testEndpoint, http.NoBody)
	r.Header.Set(headerAuthorization, "Bearer "+oauthToken(t, testAdmin))
	w := newBenchWriter()
	assertAllocs(t, verifiedTokenAllocs+oauthDenyAllocs, func() {
		w.reset()
		h.ServeHTTP(w, r)
		if w.status != http.StatusForbidden {
			t.Fatalf("Middleware = %d, want 403", w.status)
		}
	})
}

// FuzzOriginalPath checks the challenge CheckHandler answers for any X-Original-URI
// value: it names the metadata of the path url.ParseRequestURI reads from it, the bare
// one for no path or "/", which a root Mount serves or redirects to its clean path.
func FuzzOriginalPath(f *testing.F) {
	for _, seed := range []string{"", pathRoot, testEndpoint, " /mcp", "/mcp/tools?x=%22", "/a%2Fb#f", "*", "http://h",
		"https://u@h/p", "//x/y", "/a/../b", "/a b", "/%zz", "mcp", "/\u00e9\xff", testToolPath, testToolPath + "/"} {
		f.Add(seed)
	}
	g := mustGate(f, validOAuth())
	mux := http.NewServeMux()
	g.Mount(mux, pathRoot)
	h := g.CheckHandler()
	f.Fuzz(func(t *testing.T, original string) {
		path := referenceOriginalPath(original)
		meta := testAPIOrigin + "/.well-known/oauth-protected-resource" + path
		r := newReq(t, http.MethodGet, testAPIOrigin+"/auth/check", http.NoBody)
		r.Header.Set("X-Original-Uri", original)
		w := serve(h, r)
		want := `Bearer realm="restricted", resource_metadata="` + meta + `"`
		if w.Code != http.StatusUnauthorized || w.Header().Get(headerChallenge) != want {
			t.Fatalf("CheckHandler with X-Original-URI %q = %d %q, want 401 %q", original, w.Code,
				w.Header().Get(headerChallenge), want)
		}
		got := serve(mux, newReq(t, http.MethodGet, meta, http.NoBody))
		var doc map[string]any
		served := got.Code == http.StatusOK && json.Unmarshal(got.Body.Bytes(), &doc) == nil &&
			doc[memberResource] == testAPIOrigin+path
		redirected := got.Code >= http.StatusMultipleChoices && got.Code < http.StatusBadRequest &&
			got.Header().Get("Location") != ""
		if !served && !redirected {
			t.Fatalf("GET %s = %d %q, want 200 naming %s, or the redirect to its clean path", meta, got.Code,
				got.Body.String(), testAPIOrigin+path)
		}
	})
}

// referenceOriginalPath returns the escaped path url.ParseRequestURI reads from
// target, "" when it reads none, an error or only "/".
func referenceOriginalPath(target string) string {
	u, err := url.ParseRequestURI(target)
	if err != nil || !strings.HasPrefix(u.Path, "/") || u.Path == "/" {
		return ""
	}
	return u.EscapedPath()
}

// FuzzGateResourceMetadata checks that a strict reader reads back the document of
// any request host and path, whatever its query: the resource they name, as written,
// the issuer, the scopes and the bearer method.
func FuzzGateResourceMetadata(f *testing.F) {
	for _, seed := range [][2]string{
		{"api.example", ".well-known/oauth-protected-resource/mcp"}, {"", ""}, {`a"b\c`, "x/y/\u00e9\"\\"},
		{"h\xff", "x/y/z\xff"}, {"\u2028<&>", "x/y/"}, {"x\x00y\x7f", "a/b/c/d?e#f"},
		{`\ud800`, "%2F/%zz/\xed\xa0\x80"},
	} {
		f.Add(seed[0], seed[1])
	}
	const first = "/Tool/v1/"
	h := mustGate(f, validOAuth()).resourceMetadata(first, []string{testRead})
	f.Fuzz(func(t *testing.T, host, path string) {
		r := newReq(t, http.MethodGet, pathResourceMetadata, http.NoBody)
		r.TLS, r.Host, r.URL = &tls.ConnectionState{}, host, &url.URL{Path: pathRoot + path, RawQuery: "q=1"}
		w := serve(h, r)
		described := first
		if segments := strings.SplitN(r.URL.EscapedPath(), pathRoot, describedAt+1); len(segments) > describedAt {
			described = pathRoot + segments[describedAt]
		}
		want := object(
			textMember(memberResource, "https://"+host+described),
			arrayMember("authorization_servers", testIssuerURL), arrayMember("scopes_supported", testRead),
			arrayMember("bearer_methods_supported", testBearerMethod))
		if got := readBack(t, w.Body.Bytes()); w.Code != http.StatusOK || !slices.Equal(got, want) {
			t.Fatalf("metadata of host %q, path %q = %d %s, read back as %q, want 200 %q", host, pathRoot+path,
				w.Code, w.Body, got, want)
		}
	})
}
